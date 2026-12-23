//! Safe catalog and offline-storage commands. Only the platform Runtime owns
//! password entry and native slot primitives; no Safe agent is launched here.
use crate::controller::{self, AppMode, Call, Result};
use crate::run;
use oblivion_wire::control::{valid_id, Operation};
use oblivion_wire::{safe_resources, session_title, volume};
use std::io::Write;
use zeroize::Zeroizing;

const HELP: &str = "Use safe open NAME [--already-open], safe rename NAME NEW_NAME, safe grow NAME MIB, safe resources NAME [--memory MIB] [--cpus N], safe delete NAME, safe password NAME, or safe task status|review|start|retry|cancel NAME";

#[derive(Debug, Eq, PartialEq)]
pub struct Command {
    action: Action,
}

impl Command {
    /// `safe open --already-open` never unlocks Oblivion, so while it is
    /// locked it is answered like a command that only reads (L-107). A plain
    /// `safe open` unlocks it first and must start the runtime.
    pub fn only_reads(&self) -> bool {
        matches!(
            self.action,
            Action::Open {
                already_open: true,
                ..
            }
        )
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Action {
    Open { name: String, already_open: bool },
    Rename { name: String, title: String },
    Grow { name: String, mib: u64 },
    /// Without a value, says the Safe's RAM and CPUs.
    Resources {
        name: String,
        memory_mib: Option<u32>,
        cpus: Option<u8>,
    },
    Delete { name: String },
}

impl Action {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Open { name, .. } | Self::Delete { name } => session_title::validate(name)?,
            Self::Rename { name, title } => {
                session_title::validate(name)?;
                session_title::validate(title)?;
            }
            Self::Grow { name, mib } => {
                session_title::validate(name)?;
                volume::size(*mib).map_err(|_| {
                    "Choose the new size in MiB, from 128 to 1048576."
                })?;
            }
            Self::Resources { name, memory_mib, cpus } => {
                session_title::validate(name)?;
                if memory_mib.is_some_and(|mib| {
                    !(safe_resources::MIN_MEMORY_MIB..=safe_resources::MAX_MEMORY_MIB).contains(&mib)
                }) {
                    return Err("Choose the Safe's RAM in MiB, from 1024 to 32768.".into());
                }
                if cpus.is_some_and(|cpus| !(1..=safe_resources::MAX_CPUS).contains(&cpus)) {
                    return Err("Choose from 1 to 16 CPUs for the Safe.".into());
                }
            }
        }
        Ok(())
    }
}

pub fn parse(args: &[String]) -> Result<Command> {
    let command = match args {
        [action, name, options @ ..]
            if action == "open" && (options.is_empty() || options == ["--already-open"]) =>
        {
            Action::Open {
                name: name.clone(),
                already_open: !options.is_empty(),
            }
        }
        [action, name] if action == "delete" => Action::Delete { name: name.clone() },
        [action, name, title] if action == "rename" => Action::Rename {
            name: name.clone(),
            title: title.clone(),
        },
        [action, name, mib] if action == "grow" => Action::Grow {
            name: name.clone(),
            mib: mib
                .parse()
                .map_err(|_| "Storage size must be a number in MiB")?,
        },
        [action, name, options @ ..] if action == "resources" => {
            let (mut memory_mib, mut cpus) = (None, None);
            for pair in options.chunks(2) {
                match pair {
                    [flag, value] if flag == "--memory" && memory_mib.is_none() => {
                        memory_mib = Some(value.parse().map_err(|_| "--memory takes the Safe's RAM in MiB, such as 4096")?);
                    }
                    [flag, value] if flag == "--cpus" && cpus.is_none() => {
                        cpus = Some(value.parse().map_err(|_| "--cpus takes the Safe's number of CPUs, such as 4")?);
                    }
                    _ => return Err(HELP.into()),
                }
            }
            Action::Resources { name: name.clone(), memory_mib, cpus }
        }
        _ => return Err(HELP.into()),
    };
    command.validate()?;
    Ok(Command { action: command })
}

pub fn execute<R: run::Runtime>(
    runtime: &mut R,
    command: Command,
    diagnostics: &mut impl Write,
) -> Result<i32> {
    let already_open = matches!(
        command.action,
        Action::Open {
            already_open: true,
            ..
        }
    );
    let state = controller::status(runtime)?;
    if !state.app_open {
        if already_open {
            return Err(state.closed().into());
        }
        crate::storage::execute(
            runtime,
            crate::storage::Command::Unlock { read_only: false },
        )?;
    }
    let state = if already_open {
        state
    } else {
        controller::status(runtime)?
    };
    if state.recovery_required {
        return Err("Oblivion requires recovery before opening a Safe".into());
    }
    let name = match &command.action {
        Action::Open { name, .. }
        | Action::Rename { name, .. }
        | Action::Grow { name, .. }
        | Action::Resources { name, .. }
        | Action::Delete { name } => name,
    };
    let id = state.safe(name)?;
    if !valid_id(&id) {
        return Err("invalid_safe_id".into());
    }
    if !matches!(command.action, Action::Rename { .. } | Action::Resources { .. }) {
        state.require_no_password_recovery(&id)?;
    }
    let active = state
        .open_sessions
        .iter()
        .find(|safe| safe.id.as_deref() == Some(&id));
    match command.action {
        Action::Open { .. } => {
            let slot = match active {
                Some(safe) => safe.slot,
                None if already_open => return Err("This Safe is no longer open".into()),
                None => {
                    let slot = run::free_slot(runtime, &state)?;
                    run::open_existing(runtime, &state, slot, &id)?
                }
            };
            let result = (|| {
                runtime.request(Call {
                    operation: Operation::PinSafe,
                    slot: Some(slot),
                    session: None,
                    expected_session: Some(&id),
                    secret: &[],
                })?;
                if active.is_some() {
                    writeln!(
                        diagnostics,
                        "Safe {} is already open, with its network unchanged. It stays open until you close it.",
                        state.shown_name(&id)
                    )?;
                } else {
                    writeln!(
                        diagnostics,
                        "Safe {} opened for files and offline work",
                        state.shown_name(&id)
                    )?;
                }
                Ok(0)
            })();
            if active.is_none() {
                return run::cleanup(runtime, slot, &id, result);
            }
            result
        }
        Action::Rename { title, .. } => {
            let title = crate::controller::saved_name(&title);
            if state.find_safe(&title)?.is_some_and(|other| other != id) {
                return Err("A Safe with this name already exists".into());
            }
            let slot = if state.app_mode == AppMode::Persistent {
                None
            } else {
                Some(
                    active
                        .ok_or("Open the Safe before renaming it in this storage mode")?
                        .slot,
                )
            };
            let before = state.shown_name(&id);
            let after = crate::file_review::shown(&title);
            let rename = session_title::Rename {
                id: id.clone(),
                title,
            };
            runtime.request(Call {
                operation: Operation::RenameSession,
                slot,
                session: None,
                expected_session: slot.map(|_| id.as_str()),
                secret: &serde_json::to_vec(&rename)?,
            })?;
            writeln!(diagnostics, "Safe {before} renamed to {after}.")?;
            Ok(0)
        }
        Action::Resources { memory_mib, cpus, .. } => {
            let limits = state
                .safe_resources
                .ok_or("Unlock Oblivion before choosing a Safe's RAM and CPUs")?;
            let own = state.session_resources.get(&id).copied();
            let current = own.unwrap_or(limits.default);
            let shown = state.shown_name(&id);
            if memory_mib.is_none() && cpus.is_none() {
                writeln!(
                    diagnostics,
                    "Safe {shown}: {} MiB of RAM and {}{}. This computer can give one Safe up to {} MiB and {} CPUs.",
                    current.memory_mib,
                    processors(current.cpus),
                    if own.is_some() { "" } else { ", the default" },
                    limits.maximum.memory_mib,
                    limits.maximum.cpus
                )?;
                return Ok(0);
            }
            if state.app_mode != AppMode::Persistent || !state.sessions.contains(&id) {
                return Err("Only a saved Safe keeps its own RAM and CPUs, while Oblivion is unlocked normally. A RAM-only Safe gets the default. Nothing was changed.".into());
            }
            let resources = safe_resources::Resources {
                memory_mib: memory_mib.unwrap_or(current.memory_mib),
                cpus: cpus.unwrap_or(current.cpus),
            };
            if !resources.fits(&limits.maximum) {
                return Err(format!(
                    "This computer can give one Safe up to {} MiB of RAM and {} CPUs. Nothing was changed. (safe_resources_too_large)",
                    limits.maximum.memory_mib, limits.maximum.cpus
                )
                .into());
            }
            let change = safe_resources::Change { id: id.clone(), resources };
            runtime.request(Call {
                operation: Operation::SafeResources,
                slot: None,
                session: None,
                expected_session: None,
                secret: &serde_json::to_vec(&change)?,
            })?;
            writeln!(
                diagnostics,
                "Safe {shown} gets {} MiB of RAM and {} from the next time it opens.{}",
                resources.memory_mib,
                processors(resources.cpus),
                if active.is_some() {
                    format!(" It is open now: close it with oblivion close {shown} and open it again.")
                } else {
                    String::new()
                }
            )?;
            Ok(0)
        }
        Action::Delete { .. } => {
            if state.app_mode != AppMode::Persistent || !state.sessions.contains(&id) {
                return Err("Only a saved Safe can be deleted. A RAM-only Safe is discarded when it closes.".into());
            }
            state.require_closed([id.as_str()], "delete it")?;
            // The controller refuses to delete a parent; say so before asking.
            let children = state
                .safe_parents
                .iter()
                .filter(|entry| entry.parent == id)
                .map(|entry| state.shown_name(&entry.id))
                .collect::<Vec<_>>();
            if !children.is_empty() {
                return Err(format!(
                    "Other Safes were created from {}: {}. Delete them first. Nothing was changed. (safe_has_children)",
                    state.shown_name(&id),
                    children.join(", ")
                )
                .into());
            }
            let title = state.session_titles.get(&id).unwrap_or(&id);
            writeln!(
                diagnostics,
                "Delete the Safe {title:?} ({}). Its files, conversations, logins and installed software are removed for good. Backups and Shares you exported stay where they are.",
                &id[..8]
            )?;
            if !runtime.confirm("DELETE")? {
                writeln!(diagnostics, "Nothing was changed.")?;
                return Ok(130);
            }
            // Another Safe can be open in its own slot meanwhile.
            let slot = run::free_slot(runtime, &state)?;
            runtime.request(Call {
                operation: Operation::DeleteSession,
                slot: Some(slot),
                session: Some(&id),
                expected_session: None,
                secret: &[],
            })?;
            writeln!(diagnostics, "Safe {title:?} deleted.")?;
            Ok(0)
        }
        Action::Grow { mib, .. } => {
            if state.app_mode == AppMode::RamOnly
                || state
                    .agent_safes
                    .iter()
                    .any(|safe| safe.id == id && safe.ephemeral)
            {
                return Err("RAM-only Safe storage cannot be grown. Create a Safe with sufficient capacity.".into());
            }
            if state.app_mode != AppMode::Persistent {
                return Err("Safes can grow only while Oblivion is unlocked normally, not in RAM-only or read-only mode.".into());
            }
            if !state.sessions.contains(&id) {
                return Err("Safe storage growth requires writable persistent storage".into());
            }
            // An open Safe grows in place while its files and agents keep
            // running. A closed Safe uses a free maintenance slot and an
            // enlarged copy, so the original stays intact until verified.
            let online = match active {
                Some(safe) if matches!(safe.mode.as_deref(), Some("documents" | "agent")) => {
                    Some(safe)
                }
                Some(_) => {
                    return Err(
                        "Wait until the Safe has finished opening, then increase its storage."
                            .into(),
                    )
                }
                None => None,
            };
            let target = mib.saturating_mul(volume::MIB);
            // Said before the password: the controller refuses it only after.
            if let Some(current) = state.session_sizes.get(&id) {
                let too_small = if online.is_some() {
                    target < *current
                } else {
                    target <= *current
                };
                if too_small {
                    let relation = if online.is_some() { "at least" } else { "more than" };
                    return Err(format!(
                        "Safe {} already holds {} MiB. Choose {} {} MiB. Nothing was changed. (session_growth_only)",
                        state.shown_name(&id),
                        current / volume::MIB,
                        relation,
                        current / volume::MIB
                    )
                    .into());
                }
            }
            if let Some(available) = state.available_bytes {
                if online.is_some() {
                    let current = state.session_sizes.get(&id).copied().unwrap_or(0);
                    let needed = target
                        .saturating_sub(current)
                        .saturating_add(volume::RESERVE_BYTES);
                    if available < needed {
                        return Err(format!(
                            "Growing this Safe to {mib} MiB needs {} MiB free in the encrypted archive while it stays open, and {} MiB are free. Nothing was changed. Delete a Safe you no longer need, or choose a smaller size.",
                            needed / volume::MIB,
                            available / volume::MIB
                        )
                        .into());
                    }
                } else {
                    // Growing writes an enlarged copy and keeps the original
                    // until the copy is verified, so the whole new size is needed.
                    let needed = target.saturating_add(volume::RESERVE_BYTES);
                    if available < needed {
                        return Err(format!(
                            "Growing this Safe to {mib} MiB needs {} MiB free in the encrypted archive, because Oblivion keeps the old copy until the new one is checked, and {} MiB are free. Nothing was changed. Delete a Safe you no longer need, or choose a smaller size.",
                            needed / volume::MIB,
                            available / volume::MIB
                        )
                        .into());
                    }
                }
            }
            let slot = match online {
                Some(safe) => safe.slot,
                // The Linux worker temporarily owns this slot's mapper and
                // resize VM. A closed target must not reuse an active slot.
                None => run::free_slot(runtime, &state)?,
            };
            let secret = runtime.password("Safe password")?;
            let password = std::str::from_utf8(&secret).map_err(|_| "invalid_secret_encoding")?;
            let request = volume::Request::Grow {
                id: id.clone(),
                mib,
                password: Zeroizing::new(password.to_owned()),
            };
            request.validate()?;
            let payload = Zeroizing::new(
                serde_json::to_vec(&request).map_err(|_| "invalid_storage_request")?,
            );
            if online.is_some() {
                writeln!(
                    diagnostics,
                    "Making the Safe larger while it stays open. Files and agents keep running."
                )?;
            } else {
                writeln!(
                    diagnostics,
                    "Checking the Safe, then making it larger. This takes about a minute."
                )?;
            }
            runtime.request(Call {
                operation: Operation::SessionStorage,
                slot: Some(slot),
                session: None,
                expected_session: online.map(|_| id.as_str()),
                secret: &payload,
            })?;
            writeln!(diagnostics, "Safe storage is now {mib} MiB.")?;
            Ok(0)
        }
    }
}

fn processors(count: u8) -> String {
    if count == 1 {
        return "1 CPU".into();
    }
    format!("{count} CPUs")
}
