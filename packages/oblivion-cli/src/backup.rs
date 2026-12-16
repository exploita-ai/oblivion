//! Personal full-volume backups, separate from credential-free Share. Parsing
//! and transaction orchestration are shared; native adapters own file handles,
//! ciphertext copying, attachment cleanup and atomic output publication.
use crate::controller::{self, Call, Controller, Result, State};
use crate::run::Runtime;
use oblivion_wire::backup::{self, Finished, Kind, Outcome, Status};
use oblivion_wire::control::{Operation, valid_id};
use oblivion_wire::session_title;
use serde::Serialize;
use std::io::Write;
use std::time::Duration;
use zeroize::Zeroizing;

const HELP: &str = "Use backup export --safe SAFE FILE, backup import FILE, backup finish TRANSACTION, backup status [--json] or backup discard TRANSACTION";

pub enum Command {
    Export { safe: String, path: String },
    Import { path: String },
    Control(Control),
}
impl Command {
    /// Only reads what an open Oblivion holds (L-107).
    pub fn only_reads(&self) -> bool {
        matches!(
            self,
            Self::Control(Control {
                action: Action::Status { .. }
            })
        )
    }

    /// A finished copy prints its receipt for scripts. The diagnostics already
    /// say the same to a person at a terminal.
    pub fn prints_receipt(&self) -> bool {
        match self {
            Self::Export { .. } | Self::Import { .. } => true,
            Self::Control(control) => matches!(control.action, Action::Finish(_)),
        }
    }
}
pub struct Control {
    action: Action,
}
enum Action {
    Finish(String),
    Status { json: bool },
    Discard(String),
}

/// A copy endpoint retains the reviewed native file objects. Copy methods must
/// close their data channel and attachment before returning, including errors.
/// An unpublished Output owns cleanup of its private temporary file.
pub trait Native: Runtime {
    type Source;
    type Destination;
    type Output;

    fn prepare_import(&mut self, path: &str) -> Result<Self::Source>;
    fn source_bytes(source: &Self::Source) -> u64;
    fn prepare_export(&mut self, path: &str) -> Result<Self::Destination>;
    fn send_import(
        &mut self,
        source: &mut Self::Source,
        prepared: &backup::Imported,
        slot: Self::Slot,
    ) -> Result<oblivion_transfer::Receipt>;
    fn receive_export(
        &mut self,
        destination: Self::Destination,
        prepared: &backup::Exported,
        slot: Self::Slot,
    ) -> Result<(Self::Output, oblivion_transfer::Receipt)>;
    fn publish_export(&mut self, output: Self::Output) -> Result<String>;
}

pub fn run<R: Native>(
    runtime: &mut R,
    command: Command,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<i32>
where
    R::Slot: Default + Serialize,
{
    if let Command::Control(command) = command {
        return execute(runtime, command, output, diagnostics);
    }
    let state = writable_state(runtime)?;
    if state.recovery_required {
        return Err("Complete recovery before copying a personal backup".into());
    }
    match command {
        Command::Export { safe, path } => {
            let id = state.safe(&safe)?;
            state.require_no_password_recovery(&id)?;
            if !state.sessions.contains(&id) {
                return Err("Personal backups require a persistent Safe".into());
            }
            if state
                .open_sessions
                .iter()
                .any(|safe| safe.id.as_ref() == Some(&id))
            {
                return Err("Close the Safe before exporting its personal backup".into());
            }
            // An existing folder would read as "a file with this name exists".
            if std::path::Path::new(&path).is_dir() {
                return Err(format!(
                    "{} is a folder. Name the backup file inside it, for example {}. Nothing was changed.",
                    crate::file_review::shown(&path),
                    crate::file_review::shown(
                        &std::path::Path::new(&path)
                            .join(format!("{safe}.luks"))
                            .to_string_lossy()
                    )
                )
                .into());
            }
            let destination = runtime.prepare_export(&path)?;
            let slot = crate::run::free_slot(runtime, &state)?;
            writeln!(
                diagnostics,
                "A personal backup contains the complete encrypted Safe, including saved logins and installed software. Keep its original Safe password."
            )?;
            let secret = runtime.password("Safe password")?;
            let response = runtime.request(Call {
                operation: Operation::BackupExportBegin,
                slot: Some(slot),
                session: Some(&id),
                expected_session: Some(&id),
                secret: &secret,
            })?;
            drop(secret);
            let prepared: backup::Exported =
                serde_json::from_str(&response).map_err(|_| "invalid_backup_preparation")?;
            if !valid_id(&prepared.transaction) {
                return Err("invalid_backup_preparation".into());
            }
            let mut saved = false;
            let result = (|| {
                if prepared.safe_id != id || !backup::volume_size(prepared.bytes) {
                    return Err("invalid_backup_preparation".into());
                }
                let (publication, receipt) =
                    runtime.receive_export(destination, &prepared, slot)?;
                verify_receipt(&receipt, &prepared.transaction, prepared.bytes)?;
                copied(runtime, &prepared.transaction, slot)?;
                let path = runtime.publish_export(publication)?;
                saved = true;
                writeln!(output, "{}", serde_json::to_string(&receipt)?)?;
                writeln!(
                    diagnostics,
                    "Personal backup saved to {}",
                    crate::file_review::shown(&path)
                )?;
                Ok(0)
            })();
            if saved {
                return result;
            }
            attempt(
                runtime,
                Kind::Export,
                &prepared.transaction,
                slot,
                result,
                diagnostics,
            )
        }
        Command::Import { path } => {
            let mut source = runtime
                .prepare_import(&path)
                .map_err(|error| unusable_source(&path).map_or(error, Into::into))?;
            let bytes = R::source_bytes(&source);
            if !safe_volume(bytes) {
                return Err(INCOMPLETE_BACKUP.into());
            }
            let slot = crate::run::free_slot(runtime, &state)?;
            writeln!(
                diagnostics,
                "Restore the complete Safe with its original identity and saved logins. It will remain offline after restoration."
            )?;
            // The controller refuses a backup that does not fit before it
            // records a transaction, so such a refusal leaves nothing behind.
            let response = match runtime.request(Call {
                operation: Operation::BackupImportBegin,
                slot: Some(slot),
                session: None,
                expected_session: None,
                secret: &serde_json::to_vec(&backup::Import { bytes })
                    .map_err(|_| "invalid_backup_request")?,
            }) {
                Err(error) if error.to_string() == "insufficient_restore_space" => {
                    unfinished_imports(runtime, "", diagnostics)?;
                    return Err(error);
                }
                response => response?,
            };
            let prepared: backup::Imported =
                serde_json::from_str(&response).map_err(|_| "invalid_backup_preparation")?;
            if !valid_id(&prepared.transaction) {
                return Err("invalid_backup_preparation".into());
            }
            let result: Result<i32> = (|| {
                if !backup::volume_size(prepared.maximum) {
                    return Err("invalid_backup_preparation".into());
                }
                if bytes > prepared.maximum {
                    return Err("insufficient_restore_space".into());
                }
                writeln!(
                    diagnostics,
                    "Copying and checking the backup. This can take a minute."
                )?;
                let receipt = runtime.send_import(&mut source, &prepared, slot)?;
                verify_receipt(&receipt, &prepared.transaction, bytes)?;
                copied(runtime, &prepared.transaction, slot)?;
                let finished = finish_import(runtime, &prepared.transaction, slot, diagnostics)?;
                writeln!(output, "{}", serde_json::to_string(&finished)?)?;
                writeln!(diagnostics, "Safe {} restored offline.", finished.safe_id)?;
                Ok(0)
            })();
            if matches!(&result, Err(error) if error.to_string() == "insufficient_restore_space") {
                unfinished_imports(runtime, &prepared.transaction, diagnostics)?;
            }
            finish_attempt(runtime, &prepared.transaction, slot, result, diagnostics)
        }
        Command::Control(_) => unreachable!("management commands return before copy preparation"),
    }
}

/// A restore stopped before it finished keeps its copy, which holds room in
/// the archive: one copied in this opening can still be finished, any other
/// only discarded. Name each one when another restore does not fit.
fn unfinished_imports<R: Runtime>(
    runtime: &mut R,
    current: &str,
    diagnostics: &mut impl Write,
) -> Result<()>
where
    R::Slot: Default,
{
    let Ok(state) = status(runtime) else {
        return Ok(());
    };
    for entry in state.transactions.iter().filter(|entry| {
        entry.kind == Kind::Import
            && entry.outcome != Outcome::Committed
            && !entry.active
            && entry.transaction != current
    }) {
        if entry.outcome == Outcome::Copied {
            writeln!(
                diagnostics,
                "An unfinished restore holds room in the archive. Finish it with `oblivion backup finish {0}`, or remove it with `oblivion backup discard {0}`.",
                entry.transaction
            )?;
        } else {
            writeln!(
                diagnostics,
                "An incomplete restore can hold room in the archive. Remove it with `oblivion backup discard {}`.",
                entry.transaction
            )?;
        }
    }
    Ok(())
}

fn verify_receipt(
    receipt: &oblivion_transfer::Receipt,
    transaction: &str,
    bytes: u64,
) -> Result<()> {
    if receipt.id != transaction || receipt.entries != 1 || receipt.bytes != bytes {
        return Err("invalid_backup_receipt".into());
    }
    Ok(())
}

pub fn parse(args: &[String]) -> Result<Command> {
    let Some((action, rest)) = args.split_first() else {
        return Err(HELP.into());
    };
    match (action.as_str(), rest) {
        ("export", [flag, safe, path]) if flag == "--safe" && input(safe) && input(path) => {
            session_title::validate(safe)?;
            Ok(Command::Export {
                safe: safe.clone(),
                path: path.clone(),
            })
        }
        ("export", [path, flag, safe]) if flag == "--safe" && input(safe) && input(path) => {
            session_title::validate(safe)?;
            Ok(Command::Export {
                safe: safe.clone(),
                path: path.clone(),
            })
        }
        ("import", [path]) if input(path) => Ok(Command::Import { path: path.clone() }),
        ("finish", [transaction]) if valid_id(transaction) => Ok(Command::Control(Control {
            action: Action::Finish(transaction.clone()),
        })),
        ("status", []) => Ok(Command::Control(Control {
            action: Action::Status { json: false },
        })),
        ("status", [flag]) if flag == "--json" => Ok(Command::Control(Control {
            action: Action::Status { json: true },
        })),
        ("discard", [transaction]) if valid_id(transaction) => Ok(Command::Control(Control {
            action: Action::Discard(transaction.clone()),
        })),
        _ => Err(HELP.into()),
    }
}

fn input(value: &str) -> bool {
    !value.is_empty() && !value.starts_with('-') && !value.contains('\0')
}

/// Why `backup finish` cannot use this transaction, and what to do instead.
/// Only a verified copy from the current unlocked opening can be finished.
fn unfinishable<S>(entry: &oblivion_wire::backup::Entry<S>) -> String {
    let transaction = &entry.transaction;
    if entry.kind != Kind::Import {
        format!("Only a backup import can be finished, and {transaction} is an export.")
    } else if entry.active {
        "This backup is still being copied. Wait for it to finish, then run the command again."
            .into()
    } else if entry.outcome == Outcome::Committed {
        "This backup was already restored.".into()
    } else {
        format!(
            "Only a verified copy from this unlocked Oblivion opening can be finished. Remove this one with oblivion backup discard {transaction}, then run oblivion backup import FILE again."
        )
    }
}

/// Default is the controller's maintenance slot. Global reads must not inherit
/// the calling Safe's slot; all transaction mutations use their recorded slot.
pub fn writable_state<C: Controller>(controller: &mut C) -> Result<State<C::Slot>>
where
    C::Slot: Default,
{
    let state = controller::status_at(controller, Some(Default::default()))?;
    if !state.app_open {
        return Err(state.closed().into());
    }
    if state.app_mode != controller::AppMode::Persistent {
        return Err("Personal backups work only while Oblivion is unlocked normally, not in RAM-only or read-only mode.".into());
    }
    Ok(state)
}

pub fn execute<R: Runtime>(
    runtime: &mut R,
    command: Control,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<i32>
where
    R::Slot: Default + Serialize,
{
    writable_state(runtime)?;
    let state = status(runtime)?;
    match command.action {
        Action::Status { json } => {
            if json {
                writeln!(output, "{}", serde_json::to_string(&state)?)?;
                return Ok(0);
            }
            // Standard output stays empty for scripts; the person reads why.
            if state.transactions.is_empty() {
                writeln!(diagnostics, "No personal backups or restores yet.")?;
            }
            for entry in state.transactions {
                writeln!(
                    output,
                    "{}\t{}\t{}{}",
                    entry.transaction,
                    if entry.kind == Kind::Export {
                        "Export"
                    } else {
                        "Import"
                    },
                    outcome(entry.outcome),
                    entry
                        .safe_id
                        .map(|id| format!("\t{id}"))
                        .unwrap_or_default()
                )?;
            }
            Ok(0)
        }
        Action::Finish(transaction) => {
            let entry = state
                .transactions
                .iter()
                .find(|entry| entry.transaction == transaction)
                .ok_or("Backup transaction not found")?;
            if entry.kind != Kind::Import || entry.outcome != Outcome::Copied || entry.active {
                return Err(unfinishable(entry).into());
            }
            let result = finish_import(runtime, &transaction, entry.slot, diagnostics).and_then(
                |finished| {
                    writeln!(output, "{}", serde_json::to_string(&finished)?)?;
                    writeln!(diagnostics, "Safe {} restored offline.", finished.safe_id)?;
                    Ok(0)
                },
            );
            finish_attempt(runtime, &transaction, entry.slot, result, diagnostics)
        }
        Action::Discard(transaction) => {
            let entry = state
                .transactions
                .iter()
                .find(|entry| entry.transaction == transaction)
                .ok_or("Backup transaction not found")?;
            if entry.outcome == Outcome::Committed || entry.active {
                return Err("A committed or active backup cannot be discarded".into());
            }
            writeln!(
                diagnostics,
                "{} Existing Safes and committed restores remain intact.",
                if entry.kind == Kind::Import {
                    format!("Discard unfinished restore {transaction}.")
                } else {
                    format!("Remove the record of backup export {transaction}.")
                }
            )?;
            if !runtime.confirm("DISCARD")? {
                writeln!(diagnostics, "Nothing was changed.")?;
                return Ok(130);
            }
            runtime.request(Call {
                operation: Operation::BackupDiscard,
                slot: Some(entry.slot),
                session: Some(&transaction),
                expected_session: None,
                secret: &[],
            })?;
            writeln!(
                diagnostics,
                "{}",
                discarded(entry.kind, entry.outcome, &transaction)
            )?;
            Ok(0)
        }
    }
}

pub fn status<C: Controller>(controller: &mut C) -> Result<Status<C::Slot>>
where
    C::Slot: Default,
{
    let response = controller.request(Call {
        operation: Operation::BackupStatus,
        slot: Some(Default::default()),
        session: None,
        expected_session: None,
        secret: &[],
    })?;
    let status: Status<C::Slot> =
        serde_json::from_str(&response).map_err(|_| "invalid_backup_status")?;
    status.validate()?;
    Ok(status)
}

/// Called both for an already copied transaction and by the native import copy
/// engine. A lost reply is reconciled by status; the restore is never repeated.
pub fn finish_import<R: Runtime>(
    runtime: &mut R,
    transaction: &str,
    slot: R::Slot,
    diagnostics: &mut impl Write,
) -> Result<Finished>
where
    R::Slot: Default,
{
    if !valid_id(transaction) {
        return Err("invalid_backup_transaction".into());
    }
    let secret = runtime.password("Original Safe password")?;
    let password = Zeroizing::new(
        std::str::from_utf8(&secret)
            .map_err(|_| "invalid_secret_encoding")?
            .to_owned(),
    );
    let body = Zeroizing::new(
        serde_json::to_vec(&backup::Finish {
            transaction: transaction.into(),
            password,
        })
        .map_err(|_| "invalid_backup_request")?,
    );
    let response = runtime.request(Call {
        operation: Operation::BackupImportFinish,
        slot: Some(slot),
        session: None,
        expected_session: None,
        secret: &body,
    });
    drop(body);
    let finished: Finished = match response {
        Ok(response) => serde_json::from_str(&response).map_err(|_| "invalid_backup_completion")?,
        Err(error) => match committed(&status(runtime)?, transaction, slot)? {
            Some(finished) => {
                writeln!(
                    diagnostics,
                    "Restoration was confirmed by status after the connection ended; it was not repeated."
                )?;
                finished
            }
            None => return Err(error),
        },
    };
    if finished.transaction != transaction || !valid_id(&finished.safe_id) {
        return Err("invalid_backup_completion".into());
    }
    Ok(finished)
}

pub fn finish_attempt<C: Controller>(
    controller: &mut C,
    transaction: &str,
    slot: C::Slot,
    result: Result<i32>,
    diagnostics: &mut impl Write,
) -> Result<i32> {
    attempt(
        controller,
        Kind::Import,
        transaction,
        slot,
        result,
        diagnostics,
    )
}

/// A missing path or a folder, said before any restore starts.
pub fn unusable_source(path: &str) -> Option<String> {
    let shown = crate::file_review::shown(path);
    match std::fs::metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(format!(
            "There is no file at {shown}. Nothing was changed. Check the path, then run oblivion backup import again. (backup_source_not_found)"
        )),
        Ok(metadata) if metadata.is_dir() => Some(format!(
            "{shown} is a folder. A backup is the one file that oblivion backup export saved. Nothing was changed. (backup_source_is_folder)"
        )),
        _ => None,
    }
}

/// A backup file is the Safe's whole LUKS2 volume. Its header keeps no total
/// size, but every Safe is a whole number of MiB within the Safe size range,
/// and the restore refuses any other size only after the copy and the
/// password. A file cut short or with bytes added almost never has such a
/// size, so it is refused before anything is copied or asked.
fn safe_volume(bytes: u64) -> bool {
    use oblivion_wire::volume::{MIB, size};
    bytes % MIB == 0 && size(bytes / MIB).is_ok()
}

const INCOMPLETE_BACKUP: &str = "This backup file is incomplete or damaged: it is shorter or longer than a complete backup. Nothing was copied or restored. Export the backup again from the original Safe. (backup_incomplete)";

/// The restore starts the Safe without a network to read its files. These
/// codes say it did not finish starting: with a backup cut on a whole MiB,
/// its files cannot be opened.
const UNOPENED: [&str; 4] = [
    "documents_not_ready",
    "documents_guest_not_ready",
    "documents_channel_closed",
    "documents_vm_failed",
];

/// What a discard removed. The controller keeps no export's destination: an
/// export leaves its file, or its unfinished hidden file, where it wrote it.
fn discarded(kind: Kind, outcome: Outcome, transaction: &str) -> String {
    match (kind, outcome) {
        (Kind::Import, _) => {
            format!("Unfinished restore {transaction} removed, with its encrypted copy.")
        }
        (Kind::Export, Outcome::Copied) => format!(
            "Record of backup export {transaction} removed. Files in the folder you exported to were not touched."
        ),
        (Kind::Export, _) => format!(
            "Record of backup export {transaction} removed. Files in the folder you exported to were not touched: if the export stopped, its unfinished hidden file .oblivion-export-{transaction}.partial may still be there. The next export to that folder removes it, or delete it yourself."
        ),
    }
}

/// A copy stopped with Ctrl-C: its own error already says what happened.
pub const EXPORT_STOPPED: &str = "Backup export stopped. No backup file was saved.";

/// Answers to the cleanup request when Oblivion was locked or stopped while
/// the copy ran: the cleanup then cannot run, and needs no review. The
/// connection texts are those of Linux, macOS and Windows.
const ENDED_BY_LOCK: [&str; 10] = [
    "general_not_writable",
    "general_not_open",
    "failed to fill whole buffer",
    "Connection reset by peer (os error 104)",
    "Connection reset by peer (os error 54)",
    "Connection refused (os error 111)",
    "Connection refused (os error 61)",
    "Broken pipe (os error 32)",
    "The pipe has been ended. (os error 109)",
    "An existing connection was forcibly closed by the remote host. (os error 10054)",
];

/// The error says that Oblivion stopped or was locked during a request.
pub(crate) fn ended_by_stop(error: &str) -> bool {
    ENDED_BY_LOCK.contains(&error)
}

fn attempt<C: Controller>(
    controller: &mut C,
    kind: Kind,
    transaction: &str,
    slot: C::Slot,
    result: Result<i32>,
    diagnostics: &mut impl Write,
) -> Result<i32> {
    let Err(error) = &result else {
        return result;
    };
    let error = error.to_string();
    // What to do next with an import, said once the cleanup shows whether
    // Oblivion itself stopped.
    let next = match error.as_str() {
        _ if kind != Kind::Import => None,
        "family_unlock_failed"
        | "volume_unlock_failed"
        | "Password entry cancelled"
        | "Password is empty" => Some(format!(
            "The encrypted copy is kept. Try the password again with `oblivion backup finish {transaction}`, or remove the copy with `oblivion backup discard {transaction}`."
        )),
        "safe_already_exists" => Some(format!(
            "Remove the unused copy with `oblivion backup discard {transaction}`."
        )),
        // Refused before any copy: the explanation says nothing was imported.
        "insufficient_restore_space" => None,
        // Nothing was restored, so nothing is uncertain.
        "invalid_session_size" => Some(format!(
            "Nothing was restored. Remove the copy with `oblivion backup discard {transaction}`."
        )),
        // Its own error below says what happened and what to do next.
        error if UNOPENED.contains(&error) => None,
        _ => Some(format!(
            "Personal backup transaction {transaction}. Inspect `oblivion backup status --json`; do not repeat an uncertain restore."
        )),
    };
    // Another short request, such as the activity that a key sends, can
    // hold the controller for a moment: retry for up to three seconds.
    let mut attempts = 0;
    let cancelled = loop {
        let cancelled = controller.request(Call {
            operation: Operation::BackupCancel,
            slot: Some(slot),
            session: Some(transaction),
            expected_session: None,
            secret: &[],
        });
        match cancelled {
            Err(error) if error.to_string() == "controller_busy" && attempts < 30 => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            cancelled => break cancelled.err().map(|error| error.to_string()),
        }
    };
    let locked = cancelled
        .as_deref()
        .is_some_and(|error| ENDED_BY_LOCK.contains(&error));
    if kind == Kind::Export {
        // The unfinished file went with the copy's output.
        if locked {
            return Err("Oblivion stopped or was locked before the backup export finished. No backup file was saved. Unlock Oblivion and run the command again.".into());
        }
        if error != EXPORT_STOPPED {
            writeln!(
                diagnostics,
                "The backup export did not finish. No backup file was saved."
            )?;
        }
    } else if locked {
        // One sentence: the copy's own error is only the stop seen again.
        return Err(format!(
            "Oblivion stopped or was locked before the restore finished. After you unlock it, `oblivion backup status` shows what is left of {transaction}; remove an unfinished copy with `oblivion backup discard {transaction}`."
        )
        .into());
    } else if let Some(next) = next {
        writeln!(diagnostics, "{next}")?;
    }
    if let Some(error) = cancelled {
        writeln!(
            diagnostics,
            "Backup cleanup needs review: {}",
            crate::explain::explain(&error)
        )?;
    }
    // The restore publishes only after it read the Safe's files, so nothing
    // was restored. Not a Safe to open again or grow: the backup itself.
    if kind == Kind::Import && UNOPENED.contains(&error.as_str()) {
        return Err(format!(
            "Oblivion could not open the files in this backup, so nothing was restored. The backup file may be incomplete or damaged. Remove the copy with `oblivion backup discard {transaction}`, then export the backup again from the original Safe. If you are sure the file is complete, try again with `oblivion backup finish {transaction}`. ({error})"
        )
        .into());
    }
    result
}

pub fn copied<R: Runtime>(runtime: &mut R, transaction: &str, slot: R::Slot) -> Result<()>
where
    R::Slot: Default,
{
    let started = runtime.now();
    loop {
        let state = status(runtime)?;
        let entry = state
            .transactions
            .iter()
            .find(|entry| entry.transaction == transaction)
            .ok_or("backup_status_missing")?;
        if entry.slot != slot {
            return Err("invalid_backup_status".into());
        }
        if entry.outcome == Outcome::Copied && !entry.active {
            return Ok(());
        }
        if !matches!(
            entry.outcome,
            Outcome::Prepared | Outcome::Copying | Outcome::Copied
        ) || runtime.elapsed(&started) >= Duration::from_secs(10)
        {
            return Err("backup_copy_requires_recovery".into());
        }
        runtime.wait(Duration::from_millis(100))?;
    }
}

fn committed<S: Copy + Eq>(
    status: &Status<S>,
    transaction: &str,
    slot: S,
) -> Result<Option<Finished>> {
    let Some(entry) = status
        .transactions
        .iter()
        .find(|entry| entry.transaction == transaction)
    else {
        return Ok(None);
    };
    if entry.slot != slot {
        return Err("invalid_backup_status".into());
    }
    if entry.kind != Kind::Import || entry.outcome != Outcome::Committed {
        return Ok(None);
    }
    Ok(Some(Finished {
        transaction: transaction.into(),
        safe_id: entry.safe_id.clone().ok_or("invalid_backup_completion")?,
    }))
}

fn outcome(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Prepared => "Prepared",
        Outcome::Copying => "Copying",
        Outcome::Copied => "Copied",
        Outcome::Committed => "Restored",
        Outcome::RecoveryRequired => "Recovery required",
        Outcome::Cancelled => "Cancelled",
    }
}
