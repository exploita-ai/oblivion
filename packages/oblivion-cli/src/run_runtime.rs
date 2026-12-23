//! One launch workflow shared by native frontends. Runtime adapters own human
//! interaction, validated platform slots, monotonic clocks and terminal leases.
use crate::controller::{self, AgentSafeState, AppMode, Call, Controller, Result, State};
use crate::run::Options;
use oblivion_transport::Transport;
use oblivion_wire::control::Operation;
use oblivion_wire::control_client;
use std::io::IsTerminal;
use std::time::Duration;
use zeroize::Zeroizing;

pub const PASSWORD_MINIMUM: usize = 16;
pub const NEW_PASSWORD_GUIDANCE: &str = "Choose a password of at least 16 characters. Nobody can recover it: without it, the data stays encrypted.";

#[derive(Clone, Copy, Default)]
pub struct Context {
    pub prefer_ephemeral: bool,
}

/// How Oblivion was opened, for the line that says what it keeps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenMode {
    Saved,
    ReadOnly,
    RamOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notice<'a> {
    WaitingForConnection,
    StillWaiting,
    SafeCreated { id: &'a str, title: &'a str },
    StorageCapacity(u64),
    StorageCreated,
    KeptOpen(OpenMode),
    IncompleteStorageReview,
    IncompleteStorageDiscarded,
    BackingRepairReview,
    BackingRepaired,
    /// A network route chosen on launch is saved with the Safe.
    TransportSaved {
        safe: &'a str,
        route: &'a str,
    },
}

impl Notice<'_> {
    pub fn write(self, output: &mut impl std::io::Write) -> Result<()> {
        match self {
            Self::WaitingForConnection => {
                writeln!(output, "Waiting for the protected connection…")?
            }
            Self::StillWaiting => writeln!(
                output,
                "Still no connection. Tor can take a few minutes. If this Safe uses a proxy, check its address, user name and password. Press Ctrl+C to stop."
            )?,
            Self::SafeCreated { id, title } => writeln!(
                output,
                "Safe \"{title}\" created and opened. Its ID starts with {}.",
                id.get(..8).ok_or("invalid_safe_id")?
            )?,
            Self::StorageCapacity(bytes) => writeln!(
                output,
                "Creating the encrypted archive that holds your Safes: up to {:.1} GB.",
                bytes as f64 / 1e9
            )?,
            Self::StorageCreated => writeln!(
                output,
                "Encrypted archive created. Oblivion asks for its password whenever it is locked."
            )?,
            Self::KeptOpen(mode) => writeln!(
                output,
                "{}It stays open until you run oblivion lock or the automatic lock closes it.",
                match mode {
                    OpenMode::Saved => "Oblivion is open. ",
                    OpenMode::ReadOnly =>
                        "Oblivion is open to read only: saved Safes stay closed and are not listed, and nothing you change is saved. Start a temporary Safe with oblivion run --ephemeral AGENT. ",
                    OpenMode::RamOnly =>
                        "Oblivion is open in RAM-only mode: saved Safes stay closed and are not listed, and nothing is written to disk. Start a temporary Safe with oblivion run --ephemeral AGENT. ",
                }
            )?,
            Self::IncompleteStorageReview => writeln!(
                output,
                "Only the unfinished app archive is removed. Published encrypted storage is preserved."
            )?,
            Self::IncompleteStorageDiscarded => writeln!(
                output,
                "Incomplete setup removed. Run oblivion init to create encrypted storage."
            )?,
            Self::BackingRepairReview => writeln!(
                output,
                "Repair the runtime storage filesystem. Repair can replay its journal and change filesystem metadata."
            )?,
            Self::BackingRepaired => {
                writeln!(output, "Storage backing repaired. Oblivion remains locked.")?
            }
            Self::TransportSaved { safe, route } => writeln!(
                output,
                "Safe {safe} now uses {route}, also the next times it opens. Change it with oblivion network set --safe {safe}."
            )?,
        }
        Ok(())
    }
}

pub trait Runtime: Controller {
    type Mark;
    fn slots(&self) -> Vec<Self::Slot>;
    fn password(&mut self, label: &'static str) -> Result<Zeroizing<Vec<u8>>>;
    /// A proxy password piped to standard input with --password-stdin. Typed
    /// into a terminal it would show, so a terminal uses the hidden prompt.
    fn piped_password(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        let input = std::io::stdin();
        if input.is_terminal() {
            return Err("--password-stdin reads a password piped to Oblivion. In a terminal, leave it out and type the password when asked.".into());
        }
        Ok(crate::proxy::read_piped(input.lock())?)
    }
    fn new_password(&mut self, label: &'static str) -> Result<Zeroizing<Vec<u8>>>;
    fn confirm(&mut self, word: &'static str) -> Result<bool>;
    fn now(&self) -> Self::Mark;
    fn elapsed(&self, start: &Self::Mark) -> Duration;
    /// Fails once the person asked to stop after `interruptible`.
    fn wait(&mut self, duration: Duration) -> Result<()>;
    /// From here Ctrl+C or a closed terminal must first close the Safe that
    /// this command is opening. Otherwise it would stay open without an owner.
    fn interruptible(&mut self) {}
    fn notice(&mut self, notice: Notice<'_>) -> Result<()>;
    /// `name` is the Safe as commands show it, for what is said after the
    /// agent exits.
    fn attach(
        &mut self,
        slot: Self::Slot,
        id: &str,
        name: &str,
        agent: &str,
        argv: &[String],
    ) -> Result<i32>;
    /// `name` is the Safe as the user calls it, for the Workspace header.
    fn attach_workspace(&mut self, slot: Self::Slot, id: &str, name: &str) -> Result<i32>;
}

pub fn free_slot<R: Runtime>(runtime: &R, state: &State<R::Slot>) -> Result<R::Slot> {
    runtime
        .slots()
        .into_iter()
        .find(|slot| {
            !state
                .open_sessions
                .iter()
                .any(|opened| opened.slot == *slot)
        })
        .ok_or_else(|| "No Safe slots available".into())
}

pub fn open_existing<R: Runtime>(
    runtime: &mut R,
    state: &State<R::Slot>,
    slot: R::Slot,
    id: &str,
) -> Result<R::Slot> {
    open_existing_for(runtime, state, slot, id, false)
}

fn open_existing_for<R: Runtime>(
    runtime: &mut R,
    state: &State<R::Slot>,
    slot: R::Slot,
    id: &str,
    for_agent: bool,
) -> Result<R::Slot> {
    require_id(id)?;
    let child = state.agent_safes.iter().find(|safe| safe.id == id);
    if child.is_some_and(|safe| safe.state != AgentSafeState::AwaitingStart) {
        return Err("The child Safe was not created successfully. Review its recovery state before opening.".into());
    }
    if child.is_some_and(|safe| safe.ephemeral) {
        runtime.request(Call {
            operation: Operation::OpenChildDocuments,
            slot: Some(slot),
            session: Some(id),
            expected_session: Some(id),
            secret: &[],
        })?;
        return Ok(slot);
    }
    let secret = runtime.password("Safe password")?;
    let operation = if for_agent && state.app_mode == AppMode::Persistent && child.is_none() {
        Operation::PrepareAgent
    } else {
        Operation::OpenDocuments
    };
    if for_agent {
        runtime.interruptible();
    }
    let open = |runtime: &mut R, slot| {
        runtime.request(Call {
            operation,
            slot: Some(slot),
            session: Some(id),
            expected_session: None,
            secret: &secret,
        })
    };
    let error = match open(runtime, slot) {
        Ok(_) => return Ok(slot),
        Err(error) => error,
    };
    let slot = retry_occupied_slot(runtime, state.app_mode, slot, Some(id), error.as_ref())
        .ok_or(error)?;
    open(runtime, slot)?;
    Ok(slot)
}

fn retry_occupied_slot<R: Runtime>(
    runtime: &mut R,
    mode: AppMode,
    slot: R::Slot,
    id: Option<&str>,
    error: &(dyn std::error::Error + 'static),
) -> Option<R::Slot> {
    if !matches!(
        error.downcast_ref(),
        Some(control_client::Error::Rejected(code)) if code == "vm_already_running"
    ) {
        return None;
    }
    // The slot can change while the password prompt is open. Confirm that
    // another Safe owns it before replaying a definitely rejected request.
    let current = controller::status(runtime).ok()?;
    if !current.app_open
        || current.app_mode != mode
        || current.recovery_required
        || id.is_some_and(|id| {
            !current.sessions.iter().any(|safe| safe == id)
                || current
                    .open_sessions
                    .iter()
                    .any(|safe| safe.id.as_deref() == Some(id))
        })
        || !current.open_sessions.iter().any(|safe| {
            safe.slot == slot
                && !safe.recovery_required
                && matches!(
                    safe.mode.as_deref(),
                    Some("starting" | "documents" | "agent")
                )
                && safe
                    .id
                    .as_deref()
                    .is_some_and(oblivion_wire::control::valid_id)
        })
    {
        return None;
    }
    free_slot(runtime, &current).ok()
}

/// The window limits retrying gateway_not_ready, as in the current launcher.
/// Each controller RPC keeps the platform adapter's own bounded deadline.
pub fn start_agent<R: Runtime>(runtime: &mut R, slot: R::Slot, id: &str) -> Result<()> {
    require_id(id)?;
    let started = runtime.now();
    let mut busy_since = None;
    let mut waiting = false;
    let mut reminded = false;
    loop {
        match safe_call(runtime, slot, id, Operation::StartAgent, &[]) {
            Ok(_) => return Ok(()),
            Err(error) => match error.to_string().as_str() {
                "gateway_not_ready" if runtime.elapsed(&started) < Duration::from_secs(240) => {
                    busy_since = None;
                    if !waiting {
                        runtime.notice(Notice::WaitingForConnection)?;
                        waiting = true;
                    } else if !reminded && runtime.elapsed(&started) > Duration::from_secs(30) {
                        runtime.notice(Notice::StillWaiting)?;
                        reminded = true;
                    }
                }
                "controller_busy"
                    if runtime.elapsed(&started) < Duration::from_secs(240)
                        && runtime.elapsed(busy_since.get_or_insert_with(|| runtime.now()))
                            < Duration::from_secs(3) => {}
                _ => return Err(error),
            },
        }
        runtime.wait(Duration::from_millis(500))?;
    }
}

pub fn execute<R: Runtime>(
    runtime: &mut R,
    mut options: Options<Transport>,
    context: Context,
) -> Result<i32> {
    let initial = controller::status(runtime)?;
    if !initial.app_open {
        if options.ephemeral || context.prefer_ephemeral {
            runtime.request(Call {
                operation: Operation::EnterRam,
                slot: None,
                session: None,
                expected_session: None,
                secret: &[],
            })?;
        } else {
            // Selecting an existing Safe must never replace missing storage.
            if options.safe.is_none() && !initial.general_present {
                crate::storage::create_and_unlock(runtime)?;
            } else {
                crate::storage::execute(
                    runtime,
                    crate::storage::Command::Unlock { read_only: false },
                )?;
            }
        }
    }
    let state = controller::status(runtime)?;
    if state.recovery_required {
        return Err("Oblivion requires recovery before opening a Safe".into());
    }
    if options.ephemeral && state.app_mode == AppMode::Persistent {
        return Err(
            "Your encrypted archive is open. Run oblivion lock first: an ephemeral session starts only with the archive closed.".into(),
        );
    }
    if options.name.is_some() && state.app_mode != AppMode::Persistent {
        return Err("Named persistent Safes require persistent mode. Lock and unlock encrypted storage first.".into());
    }
    let existing = options
        .safe
        .as_deref()
        .map(|name| state.resolve_safe(name))
        .transpose()?
        .flatten();
    if options.safe.is_some() && existing.is_none() {
        if state.app_mode != AppMode::Persistent {
            return Err(state.not_found().into());
        }
        return Err("Safe not found. Create it explicitly with --name NAME.".into());
    }
    if let Some(id) = existing.as_deref() {
        state.require_no_password_recovery(id)?;
    }
    if let Some(name) = options.name.as_deref()
        && state.find_safe(name)?.is_some()
    {
        let name = crate::file_review::shown(name);
        return Err(format!(
            "A Safe named {name} already exists. --name creates a new Safe; to use this one, run the same command with --safe {name}."
        )
        .into());
    }
    if let Some(opened) = state
        .open_sessions
        .iter()
        .find(|opened| opened.id == existing && existing.is_some())
    {
        if opened.mode.as_deref() == Some("starting") {
            return Err(
                "Safe is still starting. Wait for it to finish, or close it and retry.".into(),
            );
        }
        let id = existing.as_deref().ok_or("Safe failed to open")?;
        // A RAM-only Safe opened without a network device cannot go online
        // by any change: closing it discards it. Say so, not network set.
        let ram_only = state.app_mode != AppMode::Persistent
            || state
                .agent_safes
                .iter()
                .any(|safe| safe.id == id && safe.ephemeral);
        let wanted = options
            .policy
            .map(oblivion_transport::policy::Access::parse)
            .transpose()?;
        let network_requested = options.transport.is_some() || options.proxy_profile.is_some();
        let current = if (network_requested && ram_only) || (!network_requested && wanted.is_some())
        {
            Some(current_network(runtime, opened.slot, id)?)
        } else {
            None
        };
        // An agent VM started offline has no network device; a Documents
        // VM shows the same label but its agent starts with one.
        if let Some((access, label)) = &current
            && opened.mode.as_deref() == Some("agent")
            && label == "OFFLINE · NO NETWORK DEVICE"
            && (network_requested
                || wanted.is_some_and(|wanted| {
                    wanted != *access && wanted != oblivion_transport::policy::Access::Offline
                }))
        {
            return Err(if ram_only {
                "ram_safe_opened_offline"
            } else {
                "close_offline_safe_before_enabling_network"
            }
            .into());
        }
        if network_requested {
            return Err(format!(
                "This Safe is already open, so its network cannot change here. Use oblivion network set --safe {} with --tor, -x or --proxy-profile.",
                state.shown_name(id)
            )
            .into());
        }
        // The policy it already has is no change: the agent starts.
        if let (Some(policy), Some(wanted), Some((access, _))) = (options.policy, wanted, &current)
            && wanted != *access
        {
            return Err(format!(
                "This Safe is already open with another network policy, so the policy cannot change here. Nothing was changed. Use oblivion network set --safe {} --policy {}.",
                state.shown_name(id),
                if policy == "open" { "open-internet" } else { policy }
            )
            .into());
        }
        start_agent(runtime, opened.slot, id)?;
        return runtime.attach(
            opened.slot,
            id,
            &state.shown_name(id),
            &options.agent,
            &options.argv,
        );
    }
    // A mistyped proxy name is said before any Safe password is asked.
    if let Some(name) = options.proxy_profile.as_deref() {
        crate::run::require_proxy_profile(runtime, name)?;
    }
    let slot = free_slot(runtime, &state)?;
    let created = existing.is_none() && !options.ephemeral && state.app_mode == AppMode::Persistent;
    if !created && (options.memory_mib.is_some() || options.cpus.is_some()) {
        return Err("A RAM-only Safe gets the default RAM and CPUs. Unlock Oblivion normally to create a saved Safe with its own. Nothing was created.".into());
    }
    let (slot, id) = if let Some(id) = existing {
        (open_existing_for(runtime, &state, slot, &id, true)?, id)
    } else {
        let (operation, secret) = if created {
            state.require_room_for_new_safe()?;
            new_safe_resources(&state, &options)?;
            (
                Operation::CreatePrepareAgent,
                runtime.new_password("New Safe password")?,
            )
        } else {
            (Operation::PrepareAgentEphemeral, Zeroizing::default())
        };
        runtime.interruptible();
        let prepare = |runtime: &mut R, slot| {
            runtime.request(Call {
                operation,
                slot: Some(slot),
                session: None,
                expected_session: None,
                secret: &secret,
            })
        };
        let (slot, response) = match prepare(runtime, slot) {
            Ok(response) => (slot, response),
            Err(error) => {
                let slot = retry_occupied_slot(runtime, state.app_mode, slot, None, error.as_ref())
                    .ok_or(error)?;
                (slot, prepare(runtime, slot)?)
            }
        };
        let id = response.trim();
        require_id(id)?;
        (slot, id.to_owned())
    };
    let network_requested = options.transport.is_some() || options.proxy_profile.is_some();
    let reopened = !created && state.sessions.iter().any(|known| known == &id);
    let result = (|| {
        let mut shown = state.shown_name(&id);
        if created {
            let rename = oblivion_wire::session_title::Rename {
                id: id.clone(),
                title: options.name.take().map_or_else(
                    || format!("Safe {}", &id[..8]),
                    |name| crate::controller::saved_name(&name),
                ),
            };
            safe_call(
                runtime,
                slot,
                &id,
                Operation::RenameSession,
                &serde_json::to_vec(&rename)?,
            )?;
            if let Some(resources) = new_safe_resources(&state, &options)? {
                let change = oblivion_wire::safe_resources::Change { id: id.clone(), resources };
                safe_call(runtime, slot, &id, Operation::SafeResources, &serde_json::to_vec(&change)?)?;
            }
            runtime.notice(Notice::SafeCreated {
                id: &id,
                title: &rename.title,
            })?;
            shown = crate::file_review::shown(&rename.title);
        }
        let persistent = state.app_mode == AppMode::Persistent;
        // A proxy or Tor named here would go unused by a Safe saved as
        // offline: it opens without network. Refuse before anything changes.
        if reopened
            && network_requested
            && options.policy.is_none()
            && current_access(runtime, slot, &id)? == oblivion_transport::policy::Access::Offline
        {
            return Err(format!(
                "{} is set to offline: it opens without network and would not use this proxy or Tor. Nothing was changed. To go online, run the same command with --policy open-internet or --policy strict.",
                options.safe.as_deref().unwrap_or("This Safe")
            )
            .into());
        }
        if let Some(transport) = options.transport.take() {
            let route = match &transport {
                Transport::Tor {} => "Tor".to_owned(),
                Transport::Socks5 { endpoint, .. } => format!("the proxy {endpoint}"),
            };
            let command = if persistent {
                oblivion_transport::egress::Command::Save { transport }
            } else {
                oblivion_transport::egress::Command::Select { transport }
            };
            safe_call(
                runtime,
                slot,
                &id,
                Operation::Egress,
                &Zeroizing::new(serde_json::to_vec(&command)?),
            )?;
            if persistent {
                runtime.notice(Notice::TransportSaved {
                    safe: &shown,
                    route: &route,
                })?;
            }
        }
        if let Some(name) = options.proxy_profile.take() {
            let route = format!("the saved proxy {}", crate::file_review::shown(&name));
            let command = oblivion_transport::proxy_profiles::Command::Select { name };
            safe_call(
                runtime,
                slot,
                &id,
                Operation::ProxyProfiles,
                &serde_json::to_vec(&command)?,
            )?;
            if persistent {
                runtime.notice(Notice::TransportSaved {
                    safe: &shown,
                    route: &route,
                })?;
            }
        }
        if let Some(policy) = options.policy {
            let command = oblivion_transport::policy::Command {
                mode: oblivion_transport::policy::Access::parse(policy)?,
                save: state.app_mode == AppMode::Persistent,
            };
            safe_call(
                runtime,
                slot,
                &id,
                Operation::SafeAccess,
                &serde_json::to_vec(&command)?,
            )?;
        }
        start_agent(runtime, slot, &id)?;
        runtime.attach(
            slot,
            &id,
            &state.shown_name(&id),
            &options.agent,
            &options.argv,
        )
    })();
    // Only an opening performed by this launch is eligible for idle cleanup;
    // already-active Safes retain the other clients/work which own them.
    cleanup(runtime, slot, &id, result)
}

fn current_access<R: Runtime>(
    runtime: &mut R,
    slot: R::Slot,
    id: &str,
) -> Result<oblivion_transport::policy::Access> {
    Ok(current_network(runtime, slot, id)?.0)
}

/// An open Safe's policy and the label of its route.
fn current_network<R: Runtime>(
    runtime: &mut R,
    slot: R::Slot,
    id: &str,
) -> Result<(oblivion_transport::policy::Access, String)> {
    #[derive(serde::Deserialize)]
    struct Status {
        safe_access: Access,
        #[serde(default)]
        network_status: Option<Network>,
    }
    #[derive(serde::Deserialize)]
    struct Access {
        current: oblivion_transport::policy::Access,
    }
    #[derive(serde::Deserialize)]
    struct Network {
        label: String,
    }
    let status = runtime.request(Call {
        operation: Operation::Status,
        slot: Some(slot),
        session: None,
        expected_session: Some(id),
        secret: &[],
    })?;
    let status: Status = serde_json::from_str(&status).map_err(|_| "invalid_network_status")?;
    Ok((
        status.safe_access.current,
        status
            .network_status
            .map(|network| network.label)
            .unwrap_or_default(),
    ))
}

pub fn cleanup<R: Runtime, T>(
    runtime: &mut R,
    slot: R::Slot,
    id: &str,
    result: Result<T>,
) -> Result<T> {
    if result.is_err() {
        require_id(id)?;
        if let Err(error) = safe_call(runtime, slot, id, Operation::CloseIdle, &[]) {
            if error.to_string() != "session_changed" {
                return Err(error);
            }
        }
    }
    result
}

fn safe_call<R: Runtime>(
    runtime: &mut R,
    slot: R::Slot,
    id: &str,
    operation: Operation,
    secret: &[u8],
) -> Result<String> {
    runtime.request(Call {
        operation,
        slot: Some(slot),
        session: None,
        expected_session: Some(id),
        secret,
    })
}

/// A new Safe's own RAM and CPUs, the default for the one not chosen. Said
/// before its password is asked: the controller checks the same limits.
fn new_safe_resources<S, T>(
    state: &State<S>,
    options: &Options<T>,
) -> Result<Option<oblivion_wire::safe_resources::Resources>> {
    if options.memory_mib.is_none() && options.cpus.is_none() {
        return Ok(None);
    }
    let limits = state
        .safe_resources
        .ok_or("Unlock Oblivion before choosing a new Safe's RAM and CPUs")?;
    let resources = oblivion_wire::safe_resources::Resources {
        memory_mib: options.memory_mib.unwrap_or(limits.default.memory_mib),
        cpus: options.cpus.unwrap_or(limits.default.cpus),
    };
    if !resources.fits(&limits.maximum) {
        return Err(format!(
            "This computer can give one Safe up to {} MiB of RAM and {} CPUs. Nothing was created. (safe_resources_too_large)",
            limits.maximum.memory_mib, limits.maximum.cpus
        )
        .into());
    }
    Ok(Some(resources))
}

fn require_id(id: &str) -> Result<()> {
    if !oblivion_wire::control::valid_id(id) {
        return Err("invalid_safe_id".into());
    }
    Ok(())
}
