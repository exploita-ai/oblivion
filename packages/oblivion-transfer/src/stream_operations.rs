//! Recovery metadata stays beside the receiver's explicitly approved staging.
//! A pathname is never evidence of a completed copy, and publication is never
//! undone by recovery or discard.
use super::{Publication, validate_name, verify_receipt};
#[cfg(unix)]
use crate::copy_protocol::Transport;
use crate::directory::Directory;
use crate::file_identity::FileIdentity;
use crate::{Limits, Manifest, Receipt, invalid, require, validate_id};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};

#[cfg(unix)]
use crate::native_files::Request;
use crate::native_files::{
    Action, Context, Direction, State, Status, TransferEntry, TransfersPage, TransfersQuery,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    context: Context,
    target: FileIdentity,
}

pub fn begin(inbox: &Path, target: &Path, context: &Context) -> io::Result<()> {
    let root = Directory::open(inbox)?;
    root.require_private()?;
    root.lock()?;
    begin_at(&root, &Directory::open(target)?, context)
}

pub(super) fn begin_at(root: &Directory, target: &Directory, context: &Context) -> io::Result<()> {
    context.validate()?;
    root.require_private()?;
    target.require_destination()?;
    let target = target.identity()?;
    let operations = match root.create_directory("operations") {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            root.directory("operations")?
        }
        Err(error) => return Err(error),
    };
    operations.require_private()?;
    let operation = match operations.create_directory(&context.id) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            // A receiver refusal before any staging, such as too little free
            // space, leaves only the context record. The reviewed operation
            // may retry with the same ID after the Safe grows. Once staging,
            // publication, recovery or discard exists, the ID stays refused.
            let retryable = (|| -> io::Result<bool> {
                let existing = operations.directory(&context.id)?;
                existing.require_private()?;
                let names = existing.names(4)?;
                if names.len() != 1 || names[0] != "context.json" {
                    return Ok(false);
                }
                let record: Record = read(&existing, "context.json", 8192)?;
                Ok(record.version == 1
                    && record.context.id == context.id
                    && record.context.safe_id == context.safe_id
                    && record.context.opening == context.opening
                    && record.context.direction == context.direction
                    && record.context.name == context.name
                    && record.target == target
                    && optional(root.directory(&context.id))?.is_none())
            })();
            if matches!(retryable, Ok(true)) {
                return Ok(());
            }
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    let record = Record {
        version: 1,
        context: context.clone(),
        target,
    };
    let mut file = operation.create_file("context.pending")?;
    serde_json::to_writer(&mut file, &record).map_err(|_| invalid("invalid_file_operation"))?;
    file.sync_all()?;
    operation.rename("context.pending", "context.json")?;
    operation.sync()?;
    operations.sync()?;
    root.sync()
}

/// Remove every operation in an export inbox: its records and its staging.
/// The caller holds the inbox lock, so no live export uses any of them.
/// Other names, such as the Windows lock file, stay. Returns how many
/// operations were removed.
pub(super) fn remove_all(root: &Directory) -> io::Result<usize> {
    root.require_private()?;
    let mut ids = BTreeSet::new();
    if let Some(operations) = optional(root.directory("operations"))? {
        operations.require_private()?;
        operations.visit(|name| {
            if let Some(name) = name.to_str().ok().filter(|name| validate_id(name).is_ok()) {
                ids.insert(name.to_owned());
            }
            Ok(())
        })?;
    }
    ids.extend(
        root.names(crate::MAX_ENTRIES)?
            .into_iter()
            .filter(|name| validate_id(name).is_ok()),
    );
    for id in &ids {
        remove(root, id)?;
    }
    // Other names in the operations folder belong to no operation.
    if optional(root.remove_directory("operations"))?.is_some() {
        root.sync()?;
    }
    Ok(ids.len())
}

/// Remove one operation from an export inbox: its record, then its staging
/// and records, then the operations folder if nothing else is in it. Other
/// operations stay. The caller holds the inbox lock. M-220: status uses this
/// for one published export, as [`remove_all`] does for every operation.
pub(super) fn remove(root: &Directory, id: &str) -> io::Result<()> {
    validate_id(id)?;
    root.require_private()?;
    // The record goes first: a record without its staging would read as an
    // export that stopped before it finished.
    if let Some(operations) = optional(root.directory("operations"))? {
        operations.require_private()?;
        if optional(operations.remove_directory(id))?.is_some() {
            operations.sync()?;
        }
        let mut empty = true;
        operations.visit(|_| {
            empty = false;
            Ok(())
        })?;
        drop(operations);
        if empty {
            root.remove_directory("operations")?;
            root.sync()?;
        }
    }
    if optional(root.remove_directory(id))?.is_some() {
        root.sync()?;
    }
    Ok(())
}

/// How many operations in an export inbox were discarded on request. Each
/// left only its record, with the mark that lets status say it was removed.
/// L-504: the next export must not call them unfinished.
pub(super) fn discarded(root: &Directory) -> io::Result<usize> {
    let Some(operations) = optional(root.directory("operations"))? else {
        return Ok(0);
    };
    operations.require_private()?;
    let mut ids = Vec::new();
    operations.visit(|name| {
        if let Some(name) = name.to_str().ok().filter(|name| validate_id(name).is_ok()) {
            ids.push(name.to_owned());
        }
        Ok(())
    })?;
    Ok(ids
        .iter()
        .filter(|id| {
            operations
                .directory(id)
                .and_then(|operation| operation.record("discarded", 0))
                .is_ok()
        })
        .count())
}

fn read<T: serde::de::DeserializeOwned>(
    directory: &Directory,
    name: &str,
    limit: u64,
) -> io::Result<T> {
    let file = directory.record(name, limit)?;
    serde_json::from_reader(file.take(limit + 1))
        .map_err(|_| invalid("invalid_file_operation_record"))
}

fn optional<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn operation(
    root: &Directory,
    target: &Directory,
    id: &str,
    safe: &str,
    direction: Direction,
) -> io::Result<Option<(Directory, Record)>> {
    validate_id(id)?;
    validate_id(safe)?;
    let Some(operations) = optional(root.directory("operations"))? else {
        return Ok(None);
    };
    operations.require_private()?;
    read_operation(&operations, &target.identity()?, id, safe, direction)
}

fn read_operation(
    operations: &Directory,
    target: &FileIdentity,
    id: &str,
    safe: &str,
    direction: Direction,
) -> io::Result<Option<(Directory, Record)>> {
    let Some(operation) = optional(operations.directory(id))? else {
        return Ok(None);
    };
    operation.require_private()?;
    let Some(record) = optional(read::<Record>(&operation, "context.json", 8192))? else {
        return Ok(None);
    };
    record.context.validate()?;
    require(
        record.version == 1
            && record.context.id == id
            && record.context.safe_id == safe
            && record.context.direction == direction
            && record.target == *target,
        "file_operation_changed",
    )?;
    Ok(Some((operation, record)))
}

fn inspect(
    root: &Directory,
    target: &Directory,
    id: &str,
    safe: &str,
    opening: &str,
    direction: Direction,
) -> io::Result<Status> {
    validate_id(opening)?;
    let mut status = Status {
        operation_id: id.into(),
        safe_id: safe.into(),
        opening: opening.into(),
        source_opening: None,
        state: State::Unknown,
        receipt: None,
        can_recover: false,
        can_discard: false,
    };
    let Some((operation, record)) = operation(root, target, id, safe, direction)? else {
        return Ok(status);
    };
    status.source_opening = Some(record.context.opening.clone());
    if optional(operation.record("discarded", 0))?.is_some() {
        status.state = State::Discarded;
        return Ok(status);
    }
    status.state = State::Incomplete;
    status.can_discard = true;
    let Some(transaction) = optional(root.directory(id))? else {
        return Ok(status);
    };
    transaction.require_private()?;
    let publication = optional(read::<Publication>(&transaction, "publication.json", 8192))?;
    let published = optional(transaction.record("published", 0))?.is_some();
    // No publication can occur before its durable identity record. An
    // incomplete private receive is safely discardable under this same lock.
    if publication.is_none() {
        require(!published, "invalid_file_publication")?;
        return Ok(status);
    }
    let publication = publication.ok_or_else(|| invalid("invalid_file_publication"))?;
    validate_name(&publication.name)?;
    crate::validate_path(&publication.selected)?;
    require(
        publication.name == record.context.name,
        "file_operation_changed",
    )?;
    let receipt: Receipt = read(&transaction, "receipt.json", 1024)?;
    let mut manifest = transaction.record("manifest.bin", 8 * 1024 * 1024 + 12)?;
    let manifest = Manifest::read(
        &mut manifest,
        Limits {
            entries: crate::MAX_ENTRIES,
            bytes: crate::MAX_DOCUMENT_BYTES,
        },
    )?;
    verify_receipt(&receipt, id, &manifest)?;
    super::require_selection(&manifest, &publication.selected)?;
    status.can_discard = false;
    if published {
        status.state = State::Published;
        status.receipt = Some(receipt);
        return Ok(status);
    }
    // If the move happened before the completion marker, only recovery can
    // finish syncing it. Never discard that user's published output.
    let output = optional(target.source(&publication.name))?;
    let moved = output
        .as_ref()
        .map(|file| publication.source.matches(file))
        .transpose()?
        .unwrap_or(false);
    if !moved {
        if let Ok(parent) = super::selected_parent(&transaction, &publication.selected) {
            if let Some(file) = optional(
                parent.source(
                    publication
                        .selected
                        .rsplit('/')
                        .next()
                        .ok_or_else(|| invalid("invalid_file_publication"))?,
                ),
            )? {
                status.can_discard = publication.source.matches(&file)?;
            }
        }
    }
    status.state = State::Ready;
    status.can_recover = true;
    status.receipt = Some(receipt);
    Ok(status)
}

pub fn manage(
    inbox: &Path,
    target: &Path,
    id: &str,
    safe: &str,
    opening: &str,
    direction: Direction,
    action: Action,
) -> io::Result<Status> {
    let root = match Directory::open(inbox) {
        Ok(root) => root,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound && matches!(action, Action::Status) =>
        {
            validate_id(id)?;
            validate_id(safe)?;
            validate_id(opening)?;
            return Ok(Status {
                operation_id: id.into(),
                safe_id: safe.into(),
                opening: opening.into(),
                source_opening: None,
                state: State::Unknown,
                receipt: None,
                can_recover: false,
                can_discard: false,
            });
        }
        Err(error) => return Err(super::busy(error)),
    };
    root.require_private()?;
    // W-504: status also repairs an inbox a crash left empty.
    #[cfg(windows)]
    if matches!(action, Action::Status) {
        root.restore_lock()?;
    }
    if direction == Direction::Import && matches!(action, Action::Status) {
        lock_import_status(&root)?;
        root.require_private()?;
    } else {
        root.lock()?;
    }
    let target_directory = Directory::open(target)?;
    target_directory.require_destination()?;
    let status = inspect(&root, &target_directory, id, safe, opening, direction)?;
    match action {
        Action::Status => {
            // M-220: an export killed after it published leaves its records
            // in the user's folder. Once status confirms the export published
            // and verified, it removes them, under the same lock and checks as
            // the next export, and the inbox if that leaves it empty. Only
            // this operation's records go, never the copy. If removal fails,
            // the next export to this folder removes them. W-504: an inbox
            // that holds nothing else, such as one a crash left, goes too.
            if direction == Direction::Export
                && (status.state != State::Published || remove(&root, id).is_ok())
            {
                super::remove_empty_inbox(&target_directory, root);
            }
            Ok(status)
        }
        Action::Recover => {
            require(status.can_recover, "file_operation_not_recoverable")?;
            super::recover_directory_locked(&root, &target_directory, id)?;
            inspect(&root, &target_directory, id, safe, opening, direction)
        }
        Action::Discard => {
            require(status.can_discard, "file_operation_not_private")?;
            if optional(root.directory(id))?.is_some() {
                root.remove_directory(id)?;
                root.sync()?;
            }
            let (operation, _) = operation(&root, &target_directory, id, safe, direction)?
                .ok_or_else(|| invalid("file_operation_changed"))?;
            let file = operation.create_file("discarded")?;
            file.sync_all()?;
            // Read-only record handles reject existing writers on Windows.
            drop(file);
            operation.sync()?;
            inspect(&root, &target_directory, id, safe, opening, direction)
        }
    }
}

fn lock_import_status(root: &Directory) -> io::Result<()> {
    // Ctrl+C can close the sender while the receiver still holds this lock
    // to finish publication. Never inspect a partially written receipt.
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match root.lock() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(invalid("copy_in_progress"));
                }
                std::thread::sleep(remaining.min(Duration::from_millis(25)));
            }
            result => return result,
        }
    }
}

/// Inventory is a bounded set of receiver references, never permission to
/// publish or discard. Those actions still inspect fresh state under this lock.
pub fn inventory(inbox: &Path, target: &Path, query: &TransfersQuery) -> io::Result<TransfersPage> {
    query.validate()?;
    let mut page = TransfersPage {
        safe_id: query.safe_id.clone(),
        opening: query.opening.clone(),
        direction: query.direction,
        entries: Vec::new(),
        next_cursor: None,
        skipped: 0,
    };
    let target = Directory::open(target)?;
    target.require_destination()?;
    let target_identity = target.identity()?;
    let Some(root) = optional(Directory::open(inbox).map_err(super::busy))? else {
        return Ok(page);
    };
    root.require_private()?;
    root.lock()?;
    let Some(operations) = optional(root.directory("operations"))? else {
        return Ok(page);
    };
    operations.require_private()?;
    let mut ids = BTreeSet::new();
    operations.visit(|name| {
        let Ok(name) = name.to_str() else {
            return Ok(());
        };
        if validate_id(name).is_ok() && query.after.as_deref().is_none_or(|after| name > after) {
            ids.insert(name.to_owned());
            if ids.len() > query.limit + 1 {
                ids.pop_last();
            }
        }
        Ok(())
    })?;
    let more = ids.len() > query.limit;
    for id in ids.into_iter().take(query.limit) {
        if more {
            page.next_cursor = Some(id.clone());
        }
        match read_operation(
            &operations,
            &target_identity,
            &id,
            &query.safe_id,
            query.direction,
        ) {
            Ok(Some((_, record))) => page.entries.push(TransferEntry {
                operation_id: id,
                source_opening: record.context.opening,
                name: record.context.name,
            }),
            Ok(None) | Err(_) => page.skipped += 1,
        }
    }
    page.validate(query)?;
    Ok(page)
}

#[cfg(unix)]
pub fn serve<T: Transport>(
    channel: &mut T,
    inbox: &Path,
    target: &Path,
    request: Request,
) -> io::Result<()> {
    match request {
        Request::Transfers {
            safe_id,
            opening,
            after,
            limit,
        } => crate::endpoint::write_message(
            channel,
            &inventory(
                inbox,
                target,
                &TransfersQuery {
                    safe_id,
                    opening,
                    direction: Direction::Import,
                    after,
                    limit,
                },
            )?,
        ),
        Request::Import {
            id,
            safe_id,
            opening,
            name,
            replace,
        } => {
            let context = Context {
                id,
                safe_id,
                opening,
                direction: Direction::Import,
                name,
            };
            begin(inbox, target, &context)?;
            super::receive_directory_with_replace(channel, inbox, target, &context, replace)?;
            Ok(())
        }
        Request::Status {
            id,
            safe_id,
            opening,
        } => crate::endpoint::write_message(
            channel,
            &manage(
                inbox,
                target,
                &id,
                &safe_id,
                &opening,
                Direction::Import,
                Action::Status,
            )?,
        ),
        Request::Recover {
            id,
            safe_id,
            opening,
        } => crate::endpoint::write_message(
            channel,
            &manage(
                inbox,
                target,
                &id,
                &safe_id,
                &opening,
                Direction::Import,
                Action::Recover,
            )?,
        ),
        Request::Discard {
            id,
            safe_id,
            opening,
        } => crate::endpoint::write_message(
            channel,
            &manage(
                inbox,
                target,
                &id,
                &safe_id,
                &opening,
                Direction::Import,
                Action::Discard,
            )?,
        ),
    }
}

#[cfg(unix)]
pub(super) fn require_active(
    inbox: &Directory,
    target: &Directory,
    context: &Context,
) -> io::Result<()> {
    let (operation, record) = operation(
        inbox,
        target,
        &context.id,
        &context.safe_id,
        context.direction,
    )?
    .ok_or_else(|| invalid("file_operation_missing"))?;
    require(
        record.context.opening == context.opening
            && record.context.name == context.name
            && optional(operation.record("discarded", 0))?.is_none(),
        "file_operation_changed",
    )
}
