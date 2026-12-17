//! Files inspection and receiver-authoritative recovery shared by frontends.
//! Local filesystem access and private file-channel leases belong to the adapter.
use crate::controller::{self, Call, Controller, Result};
use oblivion_transfer::browser;
use oblivion_transfer::native_files::{
    Action, Direction, Status, TRANSFERS_PAGE_LIMIT, TransfersPage, TransfersQuery,
};
use oblivion_wire::control::{Operation, valid_id};
use oblivion_wire::idle::{Opening, View};
use serde_json::json;
use std::io::Write;

/// What a finished copy prints: a sentence, or with --json the receipt.
pub fn completed(receipt: &oblivion_transfer::Receipt, json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string(receipt)?);
    }
    let noun = if receipt.entries == 1 { "item" } else { "items" };
    Ok(format!("Copied {} {noun}, {} bytes.", receipt.entries, receipt.bytes))
}

const HELP: &str = "Choose files import, export, list, transfers, status, recover or discard";

pub struct Command {
    safe: String,
    action: CommandAction,
    expected_opening: Option<String>,
    json: bool,
}

impl Command {
    /// Only reads what an open Oblivion holds (L-107).
    pub fn only_reads(&self) -> bool {
        matches!(
            &self.action,
            CommandAction::List(_)
                | CommandAction::Transfers {
                    destination: None,
                    ..
                }
                | CommandAction::Manage {
                    destination: None,
                    action: Action::Status,
                    ..
                }
        )
    }

    /// Native frontends without a local publication endpoint reject these
    /// commands before runtime discovery. Guest metadata uses only its lease.
    pub fn needs_local_filesystem(&self) -> bool {
        matches!(
            &self.action,
            CommandAction::Transfers {
                destination: Some(_),
                ..
            } | CommandAction::Manage {
                destination: Some(_),
                ..
            }
        )
    }

    pub fn needs_live_media(&self) -> bool {
        matches!(&self.action, CommandAction::Usb { .. })
    }

    pub fn into_usb(self) -> std::result::Result<UsbCommand, Self> {
        let CommandAction::Usb { device, action } = self.action else {
            return Err(self);
        };
        Ok(UsbCommand {
            safe: self.safe,
            device,
            expected_opening: self.expected_opening,
            json: self.json,
            action,
        })
    }
}

pub struct UsbCommand {
    pub safe: String,
    pub device: String,
    pub expected_opening: Option<String>,
    pub json: bool,
    pub action: UsbAction,
}

pub enum UsbAction {
    Inventory {
        after: Option<String>,
        limit: usize,
    },
    Manage {
        operation: String,
        action: Action,
        confirmed_state: Option<String>,
    },
}

enum CommandAction {
    List(browser::Request),
    Usb {
        device: String,
        action: UsbAction,
    },
    Transfers {
        destination: Option<String>,
        after: Option<String>,
        limit: usize,
    },
    Manage {
        destination: Option<String>,
        operation: String,
        action: Action,
    },
}

/// Copy preparation, trusted local selection and approval remain explicitly
/// adapter-owned. Every other Files command is parsed and executed here.
pub fn parse(args: &[String]) -> Result<Option<Command>> {
    let operation = args.first().map(String::as_str).ok_or(HELP)?;
    if matches!(operation, "import" | "export") {
        return Ok(None);
    }
    if !matches!(
        operation,
        "list" | "transfers" | "status" | "recover" | "discard"
    ) {
        return Err(HELP.into());
    }
    let mut safe = None;
    let mut cursor = None;
    let mut limit = None;
    let mut operation_id = None;
    let mut expected_opening = None;
    let mut destination = None;
    let mut usb = None;
    let mut confirmed_state = None;
    let mut path = None;
    let mut json = false;
    let mut values = args.iter().skip(1);
    while let Some(value) = values.next() {
        match value.as_str() {
            "--safe" if safe.is_none() => {
                safe = Some(values.next().ok_or("Missing Safe name")?.clone());
            }
            "--cursor" if cursor.is_none() => {
                cursor = Some(values.next().ok_or("Missing cursor")?.clone());
            }
            "--limit" if limit.is_none() => {
                if operation != "transfers" {
                    return Err("--limit applies only to files transfers".into());
                }
                limit = Some(
                    values
                        .next()
                        .ok_or("Missing page limit")?
                        .parse::<usize>()
                        .ok()
                        .filter(|value| (1..=TRANSFERS_PAGE_LIMIT).contains(value))
                        .ok_or("Choose a page limit from 1 to 8")?,
                );
            }
            "--operation" if operation_id.is_none() => {
                operation_id = Some(values.next().ok_or("Missing operation ID")?.clone());
            }
            "--opening" if expected_opening.is_none() => {
                expected_opening = Some(values.next().ok_or("Missing opening nonce")?.clone());
            }
            "--destination" if destination.is_none() => {
                destination = Some(
                    values
                        .next()
                        .ok_or("Missing destination directory")?
                        .clone(),
                );
            }
            "--usb" if usb.is_none() => {
                let device = values.next().ok_or("Missing USB device ID")?;
                if !oblivion_wire::live_media::valid_device_id(device) {
                    return Err("Invalid USB device ID".into());
                }
                usb = Some(device.clone());
            }
            "--confirmed-state" if confirmed_state.is_none() => {
                let digest = values.next().ok_or("Missing reviewed USB state")?;
                if !oblivion_wire::live_media::valid_device_id(digest) {
                    return Err("Invalid reviewed USB state".into());
                }
                confirmed_state = Some(digest.clone());
            }
            "--json" if !json => json = true,
            "--events" | "--yes" => {
                return Err("--events and --yes apply only to file import or export".into());
            }
            value if !value.starts_with('-') && path.is_none() => path = Some(value.to_owned()),
            _ => return Err("Unknown or duplicate file option".into()),
        }
    }
    let safe = safe.ok_or("Choose a Safe with --safe NAME")?;
    oblivion_wire::session_title::validate(&safe)?;
    for value in operation_id.iter().chain(expected_opening.iter()) {
        if !valid_id(value) {
            return Err("Invalid operation or opening ID".into());
        }
    }
    if confirmed_state.is_some() && (usb.is_none() || !matches!(operation, "recover" | "discard")) {
        return Err("A reviewed state applies only to USB recover or discard".into());
    }
    if usb.is_some() && (destination.is_some() || path.is_some() || operation == "list") {
        return Err(
            "Use --usb with files transfers, status, recover or discard without a local path"
                .into(),
        );
    }
    let action = match operation {
        "list" => {
            if destination.is_some() || operation_id.is_some() || expected_opening.is_some() {
                return Err("Use files list [PATH] --safe SAFE [--cursor NAME] [--json]".into());
            }
            let request = browser::Request {
                path: path.unwrap_or_default(),
                after: cursor,
                limit: 100,
            };
            request.validate().map_err(|error| -> Box<dyn std::error::Error> {
                if error.to_string() == "invalid_path" {
                    return "Give a folder inside the Safe, such as projects or projects/notes: without .. or . parts, without a / at the start or the end, and without control characters. Nothing was listed. (invalid_path)".into();
                }
                error.into()
            })?;
            CommandAction::List(request)
        }
        "transfers" => {
            if path.is_some() || operation_id.is_some() {
                return Err("Use files transfers --safe SAFE [--destination DIRECTORY] [--cursor ID] [--limit 8] --json".into());
            }
            if cursor.as_deref().is_some_and(|cursor| !valid_id(cursor)) {
                return Err("Invalid transfer cursor".into());
            }
            let limit = limit.unwrap_or(TRANSFERS_PAGE_LIMIT);
            match usb {
                Some(device) => CommandAction::Usb {
                    device,
                    action: UsbAction::Inventory {
                        after: cursor,
                        limit,
                    },
                },
                None => CommandAction::Transfers {
                    destination,
                    after: cursor,
                    limit,
                },
            }
        }
        _ => {
            if path.is_some() || cursor.is_some() {
                return Err("Use files status, recover or discard --safe SAFE --operation ID [--destination DIRECTORY]".into());
            }
            let action = match operation {
                "recover" => Action::Recover,
                "discard" => Action::Discard,
                _ => Action::Status,
            };
            let operation = operation_id.ok_or(
                "Choose a copy with --operation ID. oblivion files transfers --safe SAFE lists the copies of a Safe.",
            )?;
            match usb {
                Some(device) => CommandAction::Usb {
                    device,
                    action: UsbAction::Manage {
                        operation,
                        action,
                        confirmed_state,
                    },
                },
                None => CommandAction::Manage {
                    destination,
                    operation,
                    action,
                },
            }
        }
    };
    Ok(Some(Command {
        safe,
        action,
        expected_opening,
        json,
    }))
}

pub trait Backend: Controller {
    fn transfers(
        &mut self,
        opening: &Opening<Self::Slot>,
        query: &TransfersQuery,
        destination: Option<&str>,
    ) -> Result<TransfersPage>;
    fn manage(
        &mut self,
        opening: &Opening<Self::Slot>,
        operation: &str,
        action: Action,
        destination: Option<&str>,
    ) -> Result<Status>;
}

/// An open Safe selected from authenticated controller state. Copy adapters
/// reuse this lookup and the fresh-opening check instead of duplicating them.
pub struct Target<S> {
    safe_id: String,
    slot: S,
}
impl<S: Copy> Target<S> {
    pub fn safe_id(&self) -> &str {
        &self.safe_id
    }
    pub fn slot(&self) -> S {
        self.slot
    }
}

/// Answers to the end of an import when Oblivion stopped or was locked, or
/// the Safe was closed, while it copied. The connection texts are those of
/// Linux, macOS and Windows.
const ENDED_BY_LOCK: [&str; 11] = [
    "session_changed",
    "general_not_open",
    "general_not_writable",
    "failed to fill whole buffer",
    "Connection reset by peer (os error 104)",
    "Connection reset by peer (os error 54)",
    "Connection refused (os error 111)",
    "Connection refused (os error 61)",
    "Broken pipe (os error 32)",
    "The pipe has been ended. (os error 109)",
    "An existing connection was forcibly closed by the remote host. (os error 10054)",
];

/// The error says that Oblivion stopped, was locked, or the Safe was closed
/// during the copy: std::io's text for a connection that closed included.
pub fn cut_by_stop(error: &str) -> bool {
    ENDED_BY_LOCK.contains(&error)
}

/// What to say when a stop, a lock or a closed Safe cut an import that did
/// not finish. Its staged copy stays in the Safe until it is discarded.
pub fn import_cut_by_lock(cleanup: &str, safe_id: &str, operation: &str) -> Option<String> {
    cut_by_stop(cleanup).then(|| {
        format!(
            "Oblivion stopped, was locked, or the Safe was closed before the import finished. After you unlock Oblivion and open the Safe, `oblivion files status --safe {safe_id} --operation {operation}` shows whether it finished; remove an unfinished copy with `oblivion files discard --safe {safe_id} --operation {operation}`."
        )
    })
}

/// An import with a chosen operation ID needs one this Safe has not used.
/// The Safe would refuse it too, but only after the review and the start of
/// the copy, and without saying why.
pub fn require_new_operation<B: Backend>(
    backend: &mut B,
    opening: &Opening<B::Slot>,
    operation: &str,
) -> Result<()> {
    let status = backend.manage(opening, operation, Action::Status, None)?;
    status.validate(operation, &opening.safe_id, &opening.nonce)?;
    if status.state != oblivion_transfer::native_files::State::Unknown {
        return Err("This operation ID was already used. Choose another, or leave out --operation. Nothing was copied.".into());
    }
    Ok(())
}

/// The open Safe lives only in memory, so it cannot grow: Oblivion's storage
/// is not writable while a Safe is open only in RAM-only mode. Unknown when
/// Oblivion does not answer, and then not RAM-only.
pub fn ram_only<C: Controller>(controller: &mut C, opening: &Opening<C::Slot>) -> bool {
    controller
        .request(Call {
            operation: Operation::Status,
            slot: Some(opening.slot),
            session: None,
            expected_session: Some(&opening.safe_id),
            secret: &[],
        })
        .ok()
        .and_then(|response| View::<C::Slot>::decode_status(response.as_bytes()).ok())
        .is_some_and(|view| !view.writable)
}

pub fn target<C: Controller>(controller: &mut C, name: &str) -> Result<Target<C::Slot>> {
    let state = controller::status(controller)?;
    let id = state.safe(name)?;
    if !valid_id(&id) {
        return Err("invalid_safe_id".into());
    }
    let opened = state
        .open_sessions
        .iter()
        .find(|opened| opened.id.as_deref() == Some(&id))
        .ok_or("Open the Safe before inspecting or copying files")?;
    Ok(Target {
        safe_id: id,
        slot: opened.slot,
    })
}

pub fn opening<C: Controller>(
    controller: &mut C,
    target: &Target<C::Slot>,
    expected: Option<&str>,
) -> Result<Opening<C::Slot>> {
    let response = controller.request(Call {
        operation: Operation::Status,
        slot: Some(target.slot),
        session: None,
        expected_session: Some(&target.safe_id),
        secret: &[],
    })?;
    let current = View::<C::Slot>::decode_status(response.as_bytes())?.state;
    if current.host.as_ref().is_some_and(|host| host.closing) {
        return Err("Safe opening changed; reopen Files before continuing".into());
    }
    let opening = current
        .safes
        .into_iter()
        .find(|entry| {
            entry.opening.slot == target.slot
                && entry.opening.safe_id == target.safe_id
                && !entry.closing
        })
        .ok_or("Safe opening changed; reopen Files before continuing")?
        .opening;
    if !valid_id(&opening.nonce) {
        return Err("invalid_safe_opening".into());
    }
    if expected.is_some_and(|expected| expected != opening.nonce) {
        return Err("Safe opening changed; inspect the operation again".into());
    }
    Ok(opening)
}

pub fn execute<B: Backend>(
    backend: &mut B,
    command: Command,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<i32> {
    if command.needs_live_media() {
        return Err("USB transfer records require the Live launcher".into());
    }
    let target = target(backend, &command.safe)?;
    if let CommandAction::List(request) = command.action {
        // The Safe answers the same for a folder that is not there and for a
        // path that names a file.
        let missing = || -> Box<dyn std::error::Error> {
            format!(
                "There is no folder {} in this Safe. Check the path, or list the folder above it. (directory_unavailable)",
                crate::file_review::shown(&request.path)
            )
            .into()
        };
        let response = backend
            .request(Call {
                operation: Operation::Browse,
                slot: Some(target.slot),
                session: None,
                expected_session: Some(&target.safe_id),
                secret: &serde_json::to_vec(&request)?,
            })
            .map_err(|error| {
                if error.to_string() == "directory_unavailable" {
                    return missing();
                }
                error
            })?;
        let response: browser::Response =
            serde_json::from_str(&response).map_err(|_| "invalid_directory_response")?;
        let browser::Response::Page(page) = response else {
            return Err(missing());
        };
        page.validate(&request)?;
        if command.json {
            write_directory_page(output, &page)?;
        } else {
            for entry in page.entries {
                writeln!(
                    output,
                    "{}{}\t{}",
                    entry.name,
                    if entry.directory { "/" } else { "" },
                    entry.bytes
                )?;
            }
        }
        return Ok(0);
    }
    let opening = opening(backend, &target, command.expected_opening.as_deref())?;
    match command.action {
        CommandAction::Transfers {
            destination,
            after,
            limit,
        } => {
            let query = TransfersQuery {
                safe_id: target.safe_id,
                opening: opening.nonce.clone(),
                direction: if destination.is_some() {
                    Direction::Export
                } else {
                    Direction::Import
                },
                after,
                limit,
            };
            let page = backend.transfers(&opening, &query, destination.as_deref())?;
            page.validate(&query)?;
            if command.json {
                writeln!(output, "{}", serde_json::to_string(&page)?)?;
                return Ok(0);
            }
            if page.entries.is_empty() && page.next_cursor.is_none() && page.skipped == 0 {
                writeln!(
                    diagnostics,
                    "{}",
                    if destination.is_some() {
                        "No recorded exports in this folder."
                    } else {
                        "No recorded imports for this Safe."
                    }
                )?;
            }
            for entry in page.entries {
                writeln!(
                    output,
                    "{}\t{}",
                    entry.operation_id,
                    crate::file_review::shown(&entry.name)
                )?;
            }
            if let Some(cursor) = page.next_cursor {
                writeln!(
                    diagnostics,
                    "More recorded operations: repeat with --cursor {cursor}"
                )?;
            }
            if page.skipped != 0 {
                writeln!(
                    diagnostics,
                    "{} unavailable records skipped. Listing does not authorize recovery or discard.",
                    page.skipped
                )?;
            }
        }
        CommandAction::Manage {
            destination,
            operation,
            action,
        } => {
            // A Safe refuses an action its copy's state does not allow, but
            // that refusal reaches here only as transfer_peer_failed.
            if !matches!(action, Action::Status) {
                let current = backend
                    .manage(&opening, &operation, Action::Status, destination.as_deref())
                    .map_err(import_status_error)?;
                current.validate(&operation, &target.safe_id, &opening.nonce)?;
                if let Some(refusal) = refused(&current, action, destination.as_deref()) {
                    return Err(refusal.into());
                }
            }
            let result = backend
                .manage(&opening, &operation, action, destination.as_deref())
                .map_err(|error| {
                    if matches!(action, Action::Status) {
                        import_status_error(error)
                    } else {
                        error
                    }
                })?;
            result.validate(&operation, &target.safe_id, &opening.nonce)?;
            if command.json {
                writeln!(output, "{}", serde_json::to_string(&result)?)?;
            } else {
                writeln!(output, "{}", describe(&result, destination.as_deref()))?;
            }
        }
        CommandAction::List(_) => unreachable!("listing handled before opening admission"),
        CommandAction::Usb { .. } => unreachable!("USB operation handled by the Live launcher"),
    }
    Ok(0)
}

fn import_status_error(error: Box<dyn std::error::Error>) -> Box<dyn std::error::Error> {
    if error.to_string() == "copy_in_progress" {
        return "The Safe is still finishing a file operation. The result of this copy is not confirmed. Wait a moment, then run oblivion files status again. (copy_in_progress)".into();
    }
    error
}

/// The command that runs `action` on this copy. An export's records are in
/// the folder it was exported to.
fn manage_command(
    status: &oblivion_transfer::native_files::Status,
    destination: Option<&str>,
    action: &str,
) -> String {
    format!(
        "oblivion files {action} --safe {} --operation {}{}",
        status.safe_id,
        status.operation_id,
        destination
            .map(|folder| format!(" --destination {}", crate::file_review::shown(folder)))
            .unwrap_or_default()
    )
}

/// What a file copy's recorded state means, and what can be done with it.
/// An export's records are in the folder it was exported to, which
/// `destination` names; an import's are in the Safe.
pub fn describe(
    status: &oblivion_transfer::native_files::Status,
    destination: Option<&str>,
) -> String {
    use oblivion_transfer::native_files::State;
    let manage = |action: &str| manage_command(status, destination, action);
    if let Some(folder) = destination {
        return describe_export(status, &crate::file_review::shown(folder), manage);
    }
    match status.state {
        State::Unknown => "This Safe has no record of this copy. For an export, add --destination with the folder you exported to.".into(),
        State::Incomplete if status.can_discard => format!(
            "This copy stopped before it finished. Nothing was published. Remove it with {}.",
            manage("discard")
        ),
        State::Incomplete => "This copy stopped before it finished. Nothing was published.".into(),
        State::Ready => format!(
            "This copy finished and was checked, but its files are not in the Safe yet. Publish them with {}, or remove the copy with {}.",
            manage("recover"),
            manage("discard")
        ),
        State::Published => "This copy finished and its files are in the Safe.".into(),
        State::Discarded => "This copy was removed. Nothing was published.".into(),
    }
}

/// The same for an export, whose files go to `folder` on this computer.
fn describe_export(
    status: &oblivion_transfer::native_files::Status,
    folder: &str,
    manage: impl Fn(&str) -> String,
) -> String {
    use oblivion_transfer::native_files::State;
    match status.state {
        // A finished export removes its record once it reported success.
        State::Unknown => format!(
            "There is no record of this export in {folder}. An export removes its record when it finishes: if its files are in that folder, it finished."
        ),
        State::Incomplete if status.can_discard => format!(
            "This export stopped before it finished. Nothing was exported. Remove what it left with {}.",
            manage("discard")
        ),
        State::Incomplete => "This export stopped before it finished. Nothing was exported.".into(),
        State::Ready => format!(
            "This export finished and was checked, but its files are not in {folder} yet. Put them there with {}, or remove the export with {}.",
            manage("recover"),
            manage("discard")
        ),
        State::Published => format!("This export finished and its files are in {folder}."),
        State::Discarded => "This export was removed. Nothing was exported.".into(),
    }
}

/// Said when status, recover, discard or transfers with --destination find
/// another export using that folder (W-504): it holds the folder's lock, or
/// on Windows is removing the folder. Nothing was looked at or changed.
pub const DESTINATION_BUSY: &str = "Another export into this folder is still running, so Oblivion did not look at it now. Wait until it finishes, then run this command again. (destination_busy)";

/// An error from an export's records on this computer, in words when another
/// export is using the folder. Both native backends use it.
pub fn destination_error(error: std::io::Error) -> Box<dyn std::error::Error> {
    if error.kind() == std::io::ErrorKind::WouldBlock || error.to_string() == "destination_busy" {
        return DESTINATION_BUSY.into();
    }
    error.into()
}

/// Why a copy in this state cannot be published or removed, before asking.
fn refused(
    status: &oblivion_transfer::native_files::Status,
    action: Action,
    destination: Option<&str>,
) -> Option<String> {
    use oblivion_transfer::native_files::State;
    let manage = |action: &str| manage_command(status, destination, action);
    let text = match (action, status.state) {
        (Action::Recover, _) if status.can_recover => return None,
        (Action::Discard, _) if status.can_discard => return None,
        (Action::Status, _) => return None,
        (_, State::Unknown) => match destination {
            Some(folder) => format!(
                "There is no record of this export in {}, so there is nothing to publish or remove.",
                crate::file_review::shown(folder)
            ),
            None => "This Safe has no record of this copy, so there is nothing to publish or remove. For an export, add --destination with the folder you exported to.".into(),
        },
        (Action::Recover, State::Incomplete) => format!(
            "This copy stopped before it finished and was never checked, so it cannot be published. Copy the files again, and remove this copy with {}.",
            manage("discard")
        ),
        (Action::Recover, State::Published) => "This copy is already published.".into(),
        (Action::Recover, State::Discarded) => {
            "This copy was removed, so it cannot be published. Copy the files again.".into()
        }
        (Action::Discard, State::Ready) => format!(
            "This copy finished and was checked, and part of it may already be in place, so it can only be published. Publish it with {}.",
            manage("recover")
        ),
        (Action::Discard, State::Published) => {
            "This copy is published, and Oblivion does not remove published files.".into()
        }
        (Action::Discard, State::Discarded) => "This copy was already removed.".into(),
        _ => "This copy cannot be changed in its current state.".into(),
    };
    Some(format!("{text} Nothing was changed."))
}

pub fn write_directory_page(output: &mut impl Write, page: &browser::Page) -> std::io::Result<()> {
    let entries = page.entries.iter().map(|entry| json!({
        "name": entry.name,
        "path": if page.path.is_empty() { entry.name.clone() } else { format!("{}/{}", page.path, entry.name) },
        "kind": if entry.directory { "directory" } else { "file" },
        "bytes": entry.bytes,
    })).collect::<Vec<_>>();
    writeln!(output, "{}", json!({
        "path": page.path,
        "entries": entries,
        "next_cursor": page.next,
        "skipped": page.skipped,
    }))
}
