//! Shared controller frontend. Platform adapters own authenticated connections,
//! runtime startup, slot scoping, deadlines, terminal state and attachment leases.
use oblivion_wire::control::Operation;
use serde::{Deserialize, de::DeserializeOwned};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use unicode_normalization::UnicodeNormalization;

/// Safe names compared as a person reads them. macOS file names and some
/// keyboards write "è" as "e" plus a combining mark (NFD), others as one
/// character (NFC): both spellings name the same Safe.
pub fn same_name(left: &str, right: &str) -> bool {
    left == right || left.nfc().eq(right.nfc())
}

/// A new Safe name as it is saved: one spelling (NFC) for each name.
pub fn saved_name(name: &str) -> String {
    name.nfc().collect()
}

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Secrets stay borrowed from their zeroizing owner and are never formatted.
pub struct Call<'a, S> {
    pub operation: Operation,
    pub slot: Option<S>,
    pub session: Option<&'a str>,
    pub expected_session: Option<&'a str>,
    pub secret: &'a [u8],
}

pub trait Controller {
    type Slot: Copy + Eq + DeserializeOwned;
    fn request(&mut self, call: Call<'_, Self::Slot>) -> Result<String>;
}

/// The common frontend projection of current controller state. The controller
/// emits additional platform/domain status fields; status --json preserves them.
/// Slot validation belongs to the adapter's concrete slot type.
#[derive(Deserialize)]
pub struct State<S> {
    pub app_open: bool,
    pub app_mode: AppMode,
    pub general_present: bool,
    pub general_incomplete: bool,
    pub general_bytes: u64,
    pub recovery_required: bool,
    pub backing_recovery_required: bool,
    pub sessions: Vec<String>,
    pub session_titles: BTreeMap<String, String>,
    pub open_sessions: Vec<Opened<S>>,
    pub agent_safes: Vec<AgentSafe>,
    /// Safes whose family password change did not finish.
    #[serde(default)]
    pub family_password_pending: Vec<String>,
    /// Free bytes in the archive, reported while it is open for writing.
    #[serde(default)]
    pub available_bytes: Option<u64>,
    /// Each Safe created from another one, with that parent.
    #[serde(default)]
    pub safe_parents: Vec<oblivion_share::control::Parent>,
    /// Bytes of each saved Safe, reported while the archive is writable.
    #[serde(default)]
    pub session_sizes: BTreeMap<String, u64>,
    /// Safes with an unfinished larger copy left by an interrupted grow.
    #[serde(default)]
    pub pending_growth: Vec<String>,
    /// The size of a new Safe.
    #[serde(default)]
    pub session_bytes: u64,
    /// A Safe's default and largest RAM and CPUs, while Oblivion is open.
    #[serde(default)]
    pub safe_resources: Option<oblivion_wire::safe_resources::Limits>,
    /// Saved Safes with their own RAM and CPUs; any other gets the default.
    #[serde(default)]
    pub session_resources: BTreeMap<String, oblivion_wire::safe_resources::Resources>,
}

impl<S> State<S> {
    /// Refuse a new Safe the archive has no room for, before any password
    /// is asked, with the figures (W-304). The controller checks again.
    pub fn require_room_for_new_safe(&self) -> Result<()> {
        let (Some(available), true) = (self.available_bytes, self.session_bytes > 0) else {
            return Ok(());
        };
        let needed = self
            .session_bytes
            .saturating_add(oblivion_wire::volume::RESERVE_BYTES);
        if available >= needed {
            return Ok(());
        }
        let mib = oblivion_wire::volume::MIB;
        Err(format!(
            "A new Safe needs {} MiB free in the encrypted archive and {} MiB are free. Nothing was created. Delete a Safe you no longer need, then try again. (insufficient_space)",
            needed / mib,
            available / mib
        )
        .into())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum AppMode {
    Locked,
    Persistent,
    ReadOnly,
    RamOnly,
}

#[derive(Deserialize)]
pub struct Opened<S> {
    pub slot: S,
    pub id: Option<String>,
    pub mode: Option<String>,
    pub recovery_required: bool,
}

#[derive(Deserialize)]
pub struct AgentSafe {
    pub id: String,
    pub ephemeral: bool,
    pub state: AgentSafeState,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum AgentSafeState {
    AwaitingStart,
    Failed,
    RecoveryRequired,
}

impl<S> State<S> {
    pub fn safe_ids(&self) -> BTreeSet<&String> {
        self.sessions
            .iter()
            .chain(
                self.open_sessions
                    .iter()
                    .filter_map(|safe| safe.id.as_ref()),
            )
            .chain(
                self.agent_safes
                    .iter()
                    .filter(|safe| safe.ephemeral)
                    .map(|safe| &safe.id),
            )
            .collect()
    }

    pub fn find_safe(&self, name: &str) -> Result<Option<String>> {
        let ids = self
            .safe_ids()
            .into_iter()
            .filter(|id| {
                id.as_str() == name
                    || self
                        .session_titles
                        .get(*id)
                        .is_some_and(|title| same_name(title, name))
            })
            .collect::<BTreeSet<_>>();
        match ids.len() {
            0 => Ok(None),
            1 => Ok(ids.first().map(|id| (*id).clone())),
            _ => Err("Ambiguous Safe name. Use its full identifier.".into()),
        }
    }

    /// The Safe a name, its full ID or the start of its ID identifies.
    /// Oblivion prints IDs by their first 8 hex digits, so at least 8 are
    /// needed; a start shared by several Safes is refused.
    pub fn resolve_safe(&self, name: &str) -> Result<Option<String>> {
        if let Some(id) = self.find_safe(name)? {
            return Ok(Some(id));
        }
        if !(8..=32).contains(&name.len()) || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let start = name.to_ascii_lowercase();
        let ids = self
            .safe_ids()
            .into_iter()
            .filter(|id| id.starts_with(&start))
            .collect::<Vec<_>>();
        match ids.as_slice() {
            [] => Ok(None),
            [id] => Ok(Some((*id).clone())),
            _ => Err("Several Safes have an ID that starts like this. Use more of the ID.".into()),
        }
    }

    /// Refuse, before any prompt, to use a Safe whose family password change
    /// did not finish: the controller keeps it closed until it is recovered.
    pub fn require_no_password_recovery(&self, id: &str) -> Result<()> {
        if self
            .family_password_pending
            .iter()
            .any(|pending| pending == id)
        {
            return Err(crate::explain::explain("family_password_recovery_required").into());
        }
        Ok(())
    }

    /// A Safe's name as a person reads it and can type it back in a command.
    pub fn shown_name(&self, id: &str) -> String {
        crate::file_review::shown(self.session_titles.get(id).map_or(id, String::as_str))
    }

    /// Refuse, before any prompt, a command that needs these Safes closed
    /// while one of them is open, and name that Safe.
    pub fn require_closed<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a str>,
        then: &str,
    ) -> Result<()> {
        for id in ids {
            if self
                .open_sessions
                .iter()
                .any(|opened| opened.id.as_deref() == Some(id))
            {
                let name = self.shown_name(id);
                return Err(format!(
                    "Safe {name} is open. Close it with oblivion close {name}, then {then}. Nothing was changed."
                )
                .into());
            }
        }
        Ok(())
    }

    /// A Safe and every Safe created from it, directly or through others.
    pub fn branch(&self, id: &str) -> Vec<String> {
        let mut branch = vec![id.to_owned()];
        let mut index = 0;
        while let Some(current) = branch.get(index).cloned() {
            for child in self
                .safe_parents
                .iter()
                .filter(|entry| entry.parent == current)
            {
                if !branch.contains(&child.id) {
                    branch.push(child.id.clone());
                }
            }
            index += 1;
        }
        branch
    }

    /// What to do while the archive is not open: repair it, unlock it, or
    /// create it on a new installation.
    pub fn closed(&self) -> &'static str {
        if self.backing_recovery_required {
            REPAIR_BACKING
        } else if self.general_present {
            LOCKED
        } else {
            NO_ARCHIVE
        }
    }

    /// The Safe a command names. A locked archive does not list its Safes, and
    /// RAM-only and read-only modes list only the Safes open in them, so
    /// saying that this one does not exist would be wrong.
    pub fn safe(&self, name: &str) -> Result<String> {
        if !self.app_open {
            return Err(self.closed().into());
        }
        Ok(self.resolve_safe(name)?.ok_or_else(|| self.not_found())?)
    }

    /// Why a named Safe is not among those this mode lists.
    pub fn not_found(&self) -> String {
        if self.app_mode == AppMode::Persistent {
            "Safe not found".into()
        } else {
            format!("Safe not found. {SAVED_SAFES_CLOSED}")
        }
    }
}

/// RAM-only and read-only modes neither list nor open the Safes saved in the
/// archive.
pub const SAVED_SAFES_CLOSED: &str = "Saved Safes cannot be used in RAM-only or read-only mode: lock Oblivion, then unlock it normally. Here you can start a temporary Safe with oblivion run --ephemeral AGENT.";

pub fn status<C: Controller>(controller: &mut C) -> Result<State<C::Slot>> {
    status_at(controller, None)
}

pub fn status_at<C: Controller>(
    controller: &mut C,
    slot: Option<C::Slot>,
) -> Result<State<C::Slot>> {
    let output = controller.request(Call {
        operation: Operation::Status,
        slot,
        session: None,
        expected_session: None,
        secret: &[],
    })?;
    serde_json::from_str(&output).map_err(|_| "invalid_controller_state".into())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    Status,
    StatusJson,
    Safes,
    Close { name: String },
}

impl Command {
    /// Parse controller commands for the shared top-level dispatcher. Other
    /// command families have their own parser in this crate.
    pub fn parse(args: &[String]) -> Result<Option<Self>> {
        match args.first().map(String::as_str) {
            Some("status") if args.len() == 1 => Ok(Some(Self::Status)),
            Some("status") if args.len() == 2 && args[1] == "--json" => Ok(Some(Self::StatusJson)),
            Some("safes") if args.len() == 1 => Ok(Some(Self::Safes)),
            Some("close") if args.len() == 2 => Ok(Some(Self::Close {
                name: args[1].clone(),
            })),
            Some("status") => Err("Use oblivion status, or oblivion status --json".into()),
            Some("safes") => Err("Use oblivion safes, without options".into()),
            Some("close") => {
                Err("Use oblivion close NAME, with one Safe's name from oblivion safes".into())
            }
            _ => Ok(None),
        }
    }
}

fn describe<S>(state: &State<S>, output: &mut impl Write) -> Result<()> {
    if !state.app_open {
        writeln!(output, "{}", state.closed())?;
        return Ok(());
    }
    let names = state
        .open_sessions
        .iter()
        .filter_map(|opened| opened.id.as_ref())
        .map(|id| state.session_titles.get(id).unwrap_or(id).as_str())
        .collect::<Vec<_>>();
    writeln!(
        output,
        "{}",
        match state.app_mode {
            AppMode::RamOnly => "Oblivion is open in memory only. Nothing is saved.",
            AppMode::ReadOnly => "Oblivion is open to read only: saved Safes stay closed and are not listed, and changes are not saved.",
            _ => "Oblivion is open.",
        }
    )?;
    if names.is_empty() {
        writeln!(output, "No Safe is open.")?;
    } else {
        writeln!(output, "Open Safes: {}", names.join(", "))?;
    }
    if state.recovery_required {
        writeln!(output, "A Safe did not close correctly. Run oblivion lock.")?;
    }
    // W-301: an interrupted grow leaves a copy that takes archive space.
    for id in &state.pending_growth {
        writeln!(
            output,
            "Making Safe {} larger did not finish. Its unfinished copy takes space in the archive until you lock Oblivion and unlock it again.",
            state.shown_name(id)
        )?;
    }
    Ok(())
}

/// What a command that needs an open Oblivion says while it is locked.
pub const LOCKED: &str = "Oblivion is locked. Run oblivion unlock.";
/// The same before the first archive exists.
pub const NO_ARCHIVE: &str = "No encrypted archive yet. Run oblivion to create it.";
/// The same while the storage that holds the archive needs a repair, as after
/// a crash. A stopped runtime says it too, without starting (M-104).
pub const REPAIR_BACKING: &str =
    "The encrypted archive needs a repair. Run oblivion repair-backing.";
/// What every command says once the runtime ended without the stop its
/// supervisor records, as after kill -9, and left what only oblivion runtime
/// recover clears: no start, and so no repair or unlock, succeeds before it
/// (L-501).
pub const RECOVER_RUNTIME: &str = "Oblivion stopped unexpectedly. Run oblivion runtime recover.";
/// The same while its storage also needs the repair, which starts the
/// runtime and so comes second (M-104, L-501).
pub const RECOVER_THEN_REPAIR: &str =
    "Oblivion stopped unexpectedly. Run oblivion runtime recover, then oblivion repair-backing.";

/// What a stopped runtime needs before Oblivion can unlock again, found
/// without starting it (M-104, L-501).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Need {
    /// oblivion runtime recover.
    Recover,
    /// oblivion repair-backing.
    Repair,
    /// Both, in this order.
    RecoverThenRepair,
}

impl Need {
    /// What a command that cannot start the runtime says.
    pub fn text(self) -> &'static str {
        match self {
            Self::Recover => RECOVER_RUNTIME,
            Self::Repair => REPAIR_BACKING,
            Self::RecoverThenRepair => RECOVER_THEN_REPAIR,
        }
    }

    /// What a runtime that needs oblivion runtime recover first needs, by what
    /// its storage holds. Storage that could not be read may need the repair
    /// too, so both steps are named (W-501).
    pub fn recover_first(storage: Option<oblivion_wire::runtime_storage::Stopped>) -> Self {
        use oblivion_wire::runtime_storage::Stopped;
        match storage {
            Some(Stopped::Locked | Stopped::NoArchive) => Self::Recover,
            Some(Stopped::NeedsRepair) | None => Self::RecoverThenRepair,
        }
    }

    /// Its name in the JSON of status (L-502).
    pub fn name(self) -> &'static str {
        match self {
            Self::Recover => "recover",
            Self::Repair => "repair",
            Self::RecoverThenRepair => "recover-then-repair",
        }
    }
}

/// What `status` says when the runtime is stopped. A status request only
/// looks: it never starts the runtime, so it reports it as stopped.
pub fn stopped(command: &Command, output: &mut impl Write) -> Result<i32> {
    stopped_needing(command, None, output)
}

/// The same when the stopped runtime needs a step before Oblivion can unlock,
/// as after a crash: starting it as usual would fail, so status names that
/// step (M-104, L-501). The JSON adds "needs" only then, and the manager reads
/// it (L-502).
pub fn stopped_needing(
    command: &Command,
    need: Option<Need>,
    output: &mut impl Write,
) -> Result<i32> {
    match (*command == Command::StatusJson, need) {
        (true, None) => writeln!(output, r#"{{"runtime":"stopped"}}"#)?,
        (true, Some(need)) => writeln!(
            output,
            r#"{{"runtime":"stopped","needs":"{}"}}"#,
            need.name()
        )?,
        (false, None) => writeln!(output, "Oblivion is not running. Run oblivion to start it.")?,
        (false, Some(Need::Repair)) => {
            writeln!(output, "Oblivion is not running. {REPAIR_BACKING}")?
        }
        // Stopped unexpectedly already says that it is not running.
        (false, Some(need)) => writeln!(output, "{}", need.text())?,
    }
    Ok(0)
}

pub fn execute<C: Controller>(
    controller: &mut C,
    command: Command,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<i32> {
    match command {
        Command::StatusJson => {
            writeln!(
                output,
                "{}",
                controller.request(Call {
                    operation: Operation::Status,
                    slot: None,
                    session: None,
                    expected_session: None,
                    secret: &[]
                })?
            )?;
        }
        Command::Status => describe(&status(controller)?, output)?,
        Command::Safes => {
            let state = status(controller)?;
            if !state.app_open {
                return Err(state.closed().into());
            }
            // Standard output stays empty for scripts; the person reads why.
            if state.safe_ids().is_empty() {
                if state.app_mode == AppMode::Persistent {
                    eprintln!(
                        "No Safes yet. Create one with oblivion run --name NAME AGENT, for example oblivion run --name research --tor claude."
                    );
                } else {
                    eprintln!("No Safe is open. {}", SAVED_SAFES_CLOSED);
                }
            }
            for id in state.safe_ids() {
                let name = state
                    .session_titles
                    .get(id)
                    .map(String::as_str)
                    .unwrap_or(id);
                let mode = state
                    .open_sessions
                    .iter()
                    .find(|opened| opened.id.as_ref() == Some(id))
                    .and_then(|opened| opened.mode.as_deref())
                    .unwrap_or_else(|| {
                        match state
                            .agent_safes
                            .iter()
                            .find(|safe| safe.id == *id)
                            .map(|safe| safe.state)
                        {
                            Some(AgentSafeState::AwaitingStart) => "awaiting-start",
                            Some(AgentSafeState::Failed) => "creation-failed",
                            Some(AgentSafeState::RecoveryRequired) => "recovery-required",
                            None => "locked",
                        }
                    });
                writeln!(output, "{name}\t{id}\t{mode}")?;
            }
        }
        Command::Close { name } => {
            let state = status(controller)?;
            let id = state.safe(&name)?;
            let opened = state
                .open_sessions
                .iter()
                .find(|opened| opened.id.as_deref() == Some(&id))
                .ok_or_else(|| format!("Safe {} is already closed.", state.shown_name(&id)))?;
            controller.request(Call {
                operation: Operation::Close,
                slot: Some(opened.slot),
                session: None,
                expected_session: Some(&id),
                secret: &[],
            })?;
            // Standard output stays empty for scripts; the person reads it.
            writeln!(diagnostics, "Safe {} closed.", state.shown_name(&id))?;
        }
    }
    Ok(0)
}
