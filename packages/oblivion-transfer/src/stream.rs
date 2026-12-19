//! Explicit desktop copies over an already authorized private stream.
//! Manifest, file hashes, limits and receipts use the existing copy protocol.
#[cfg(unix)]
use crate::Selection;
#[cfg(unix)]
use crate::channel::Channel;
use crate::copy_protocol;
use crate::copy_protocol::{Payload, Transport, verify_receipt};
use crate::directory::Directory;
#[cfg(unix)]
use crate::endpoint::ReceiveRequest;
use crate::endpoint::{Approval, OfferRequest, SelectionOffer, read_message, write_message};
use crate::file_identity::FileIdentity;
use crate::native_file_events::{Phase, Summary};
use crate::native_files::{Context, Direction};
use crate::validate_id;
use crate::{Limits, Manifest, Receipt, invalid, require, validate_path};
#[path = "stream_operations.rs"]
pub mod operations;

use crate::selection::{self, Input, Plan};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::io::Write;
use std::io::{self, Read};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

/// The source selection is prepared once, then retained through human review.
/// No destination connection, receiver state or source snapshot is created here.
#[cfg(unix)]
pub struct PreparedUpload {
    selection: Selection,
    context: Context,
    plan: Plan,
}

#[cfg(unix)]
impl PreparedUpload {
    pub fn prepare(
        sources: &[PathBuf],
        context: Context,
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<Self> {
        context.validate()?;
        require(
            context.direction == Direction::Import,
            "invalid_file_source",
        )?;
        let (selection, plan, _) = Selection::host_collection(
            sources,
            Limits {
                entries: crate::MAX_ENTRIES,
                bytes: crate::MAX_DOCUMENT_BYTES,
            },
            check,
        )?;
        let prepared = Self {
            selection,
            context,
            plan,
        };
        prepared.summary()?;
        Ok(prepared)
    }

    pub fn summary(&self) -> io::Result<Summary> {
        Summary::from_manifest(self.selection.manifest(), &self.plan)
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// The prepared selection can be sent again after a receiver refuses it
    /// for space: files are reopened and verified against the reviewed hashes.
    pub fn send(
        &mut self,
        channel: &mut Channel,
        approved_digest: &str,
        observer: &mut dyn FnMut(Phase, u64) -> io::Result<()>,
    ) -> io::Result<Receipt> {
        copy_protocol::send(
            channel,
            &mut self.selection,
            &self.context.id,
            approved_digest,
            observer,
        )
    }
}

/// One verified offer from a private read-only media source. The source stays
/// attached through review, and no destination or staging is opened here.
#[cfg(unix)]
pub struct PreparedMediaImport<S: Transport> {
    source: S,
    manifest: Manifest,
    context: Context,
    plan: Plan,
}

#[cfg(unix)]
impl<S: Transport> PreparedMediaImport<S> {
    pub fn prepare(mut source: S, selected: &[String], context: Context) -> io::Result<Self> {
        context.validate()?;
        require(
            context.direction == Direction::Import,
            "invalid_file_source",
        )?;
        selection::validate_rooted_paths(selected)?;
        let (manifest, plan) =
            request_selection(&mut source, selected, &context.id, |paths, offer| {
                plan_from_offer(paths, offer, Plan::rooted)
            })?;
        let prepared = Self {
            source,
            manifest,
            context,
            plan,
        };
        prepared.summary()?;
        Ok(prepared)
    }

    pub fn summary(&self) -> io::Result<Summary> {
        Summary::from_manifest(&self.manifest, &self.plan)
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// The destination has already been authorized for this exact operation
    /// and dispatched to its native Files receive endpoint by the caller.
    pub fn send<T: Transport>(
        mut self,
        destination: &mut T,
        approved_digest: &str,
        observer: &mut dyn FnMut(Phase, u64) -> io::Result<()>,
    ) -> io::Result<Receipt> {
        send_relay(
            &mut self.source,
            &self.manifest,
            &self.context.id,
            destination,
            approved_digest,
            observer,
        )
    }
}

/// A Safe Documents offer retained through review. Preparing this copy does
/// not open a destination device or send approval to the Safe.
#[cfg(unix)]
pub struct PreparedMediaExport<S: Transport> {
    source: S,
    manifest: Manifest,
    context: Context,
    plan: Plan,
}

#[cfg(unix)]
impl<S: Transport> PreparedMediaExport<S> {
    pub fn prepare(mut source: S, selected: &[String], context: Context) -> io::Result<Self> {
        context.validate()?;
        require(
            context.direction == Direction::Export
                && context.name == format!("Oblivion-{}", context.id),
            "invalid_file_destination",
        )?;
        selection::validate_paths(selected)?;
        require_document_paths(selected)?;
        let (manifest, plan) =
            request_selection(&mut source, selected, &context.id, selection_plan)?;
        let prepared = Self {
            source,
            manifest,
            context,
            plan,
        };
        prepared.summary()?;
        Ok(prepared)
    }

    pub fn summary(&self) -> io::Result<Summary> {
        Summary::from_manifest(&self.manifest, &self.plan)
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// The caller supplies the isolated writable guest only after approval.
    /// Receipt and source completion do not prove unmount or physical eject.
    pub fn send<T: Transport>(
        mut self,
        destination: &mut T,
        approved_digest: &str,
        observer: &mut dyn FnMut(Phase, u64) -> io::Result<()>,
    ) -> io::Result<Receipt> {
        send_relay(
            &mut self.source,
            &self.manifest,
            &self.context.id,
            destination,
            approved_digest,
            observer,
        )
    }
}

#[cfg(unix)]
fn send_relay(
    source: &mut impl Transport,
    manifest: &Manifest,
    id: &str,
    destination: &mut impl Transport,
    approved_digest: &str,
    observer: &mut dyn FnMut(Phase, u64) -> io::Result<()>,
) -> io::Result<Receipt> {
    source.check()?;
    let receipt = copy_protocol::send(
        destination,
        &mut MediaPayload {
            source,
            manifest,
            approval: Approval {
                id: id.into(),
                manifest_sha256: approved_digest.into(),
            },
        },
        id,
        approved_digest,
        observer,
    )?;
    source.check()?;
    write_message(source, &receipt)?;
    source.flush()?;
    let mut completed = [0; 7];
    source.read_exact(&mut completed)?;
    require(&completed == b"copied\n", "source_not_completed")?;
    Ok(receipt)
}

#[cfg(unix)]
struct MediaPayload<'a, S> {
    source: &'a mut S,
    manifest: &'a Manifest,
    approval: Approval,
}

#[cfg(unix)]
impl<S: Transport> copy_protocol::Source for MediaPayload<'_, S> {
    fn manifest(&self) -> &Manifest {
        self.manifest
    }

    fn write_payload<W: Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.source.check()?;
        write_message(self.source, &self.approval)?;
        self.source.flush()?;
        relay_payload(self.source, writer, self.manifest)?;
        writer.write_all(crate::END)
    }
}

/// A relay can release the terminator only after validating all offered bytes
/// and observing the source's own terminator.
#[cfg(unix)]
pub(crate) fn relay_payload(
    source: &mut impl Transport,
    writer: &mut impl Write,
    manifest: &Manifest,
) -> io::Result<()> {
    for entry in manifest.entries() {
        if let crate::Entry::File { size, sha256, .. } = entry {
            require(
                crate::copy_hash(source, writer, *size)? == *sha256,
                "content_changed",
            )?;
        }
    }
    let mut end = [0; 8];
    source.read_exact(&mut end)?;
    require(&end == crate::END, "invalid_transfer_end")?;
    source.check()
}

/// Personal ciphertext backups already own their reviewed Selection. They
/// share this exact source protocol without introducing native Files state.
pub fn send<T: Transport, S: copy_protocol::Source>(
    channel: &mut T,
    selection: &mut S,
    id: &str,
) -> io::Result<Receipt> {
    let digest = selection.manifest().sha256();
    copy_protocol::send(channel, selection, id, &digest, &mut |_, _| Ok(()))
}

#[cfg(unix)]
impl copy_protocol::Source for Selection {
    fn manifest(&self) -> &Manifest {
        Selection::manifest(self)
    }
    fn write_payload<W: Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.send_data(writer)
    }
}

/// The source offer and destination descriptor remain pinned during review.
/// The source receives no Approval and the receiver writes nothing in prepare.
pub struct PreparedDownload<T: Transport> {
    channel: T,
    manifest: Manifest,
    target: Directory,
    context: Context,
    plan: Plan,
    replace: bool,
}

impl<T: Transport> PreparedDownload<T> {
    pub fn prepare(
        channel: T,
        selected: &[String],
        target: &Path,
        context: Context,
    ) -> io::Result<Self> {
        Self::prepare_with_replace(channel, selected, target, context, false)
    }

    /// `replace` is true only for an explicit replace choice made before the
    /// destination names were reviewed. It can replace a regular file, never
    /// a directory, symlink or other entry.
    pub fn prepare_with_replace(
        mut channel: T,
        selected: &[String],
        target: &Path,
        context: Context,
        replace: bool,
    ) -> io::Result<Self> {
        context.validate()?;
        require(
            context.direction == Direction::Export,
            "invalid_file_destination",
        )?;
        selection::validate_paths(selected)?;
        require_document_paths(selected)?;
        let target = Directory::open(target)?;
        target.require_destination()?;
        target.identity()?;
        if replace {
            match target.source(&context.name) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Ok(existing) => require(!existing.metadata()?.is_dir(), "destination_exists")?,
                Err(error) => return Err(error),
            }
        } else {
            require_free_name(&target, &context.name)?;
        }
        let (manifest, plan) =
            request_selection(&mut channel, selected, &context.id, selection_plan)?;
        if replace {
            require_destination_available(&target, &context.name, &manifest, &plan, true)?;
        }
        #[cfg(windows)]
        crate::windows_destination::validate(&manifest, &context.name)?;
        let prepared = Self {
            channel,
            manifest,
            target,
            context,
            plan,
            replace,
        };
        prepared.summary()?;
        Ok(prepared)
    }

    pub fn summary(&self) -> io::Result<Summary> {
        Summary::from_manifest(&self.manifest, &self.plan)
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Remove what earlier exports to this folder left in .oblivion-transfers
    /// when a crash, a kill or a power loss stopped them, and say how many had
    /// finished: one stopped after its copy reached the folder leaves only
    /// its records. A discarded export leaves its record too, and is counted
    /// apart (L-504). Call it only after approval; receive does the same
    /// without counting.
    pub fn remove_leftovers(&self) -> io::Result<Leftovers> {
        let inbox = match self.target.directory(INBOX) {
            Ok(inbox) => inbox,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Leftovers::default());
            }
            Err(error) => return Err(busy(error)),
        };
        lock_inbox(&inbox)?;
        let finished = inbox
            .names(crate::MAX_ENTRIES)?
            .iter()
            .filter(|id| validate_id(id).is_ok() && finished(&inbox, &self.target, id))
            .count();
        let discarded = operations::discarded(&inbox)?;
        let removed = operations::remove_all(&inbox)?;
        remove_empty_inbox(&self.target, inbox);
        let finished = finished.min(removed);
        let discarded = discarded.min(removed - finished);
        Ok(Leftovers {
            unfinished: removed - finished - discarded,
            finished,
            discarded,
        })
    }

    /// The export leaves nothing in the destination but its published copy.
    /// On every error before publication it removes its private staging and
    /// its records: they hold plaintext, the Safe id and every path and hash.
    /// Once the copy reached the destination the records stay, without any
    /// file content: they are the only proof that the copy was verified, for
    /// status and recovery. After an error, such as a lost final
    /// acknowledgment, they stay. After success they stay until
    /// [`Received::finish`]. A process killed outright leaves everything. The
    /// next export to this folder removes whatever is left; status removes
    /// the records of an export it finds published (M-220).
    pub fn receive(
        mut self,
        approved_digest: &str,
        observer: &mut dyn FnMut(Phase, u64) -> io::Result<()>,
    ) -> io::Result<Received> {
        let summary = self.summary()?;
        require(
            approved_digest == summary.manifest_sha256,
            "offer_not_approved",
        )?;
        observer(Phase::Copying, 0)?;
        self.channel.check()?;
        // Create staging only after approval, beneath the reviewed descriptor
        // even if the destination's pathname was replaced while showing review.
        let inbox = match self.target.create_directory(INBOX) {
            Ok(directory) => {
                #[cfg(windows)]
                directory.initialize_lock()?;
                self.target.sync()?;
                directory
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                self.target.directory(INBOX).map_err(busy)?
            }
            Err(error) => return Err(busy(error)),
        };
        lock_inbox(&inbox)?;
        // Under this lock no other export uses the inbox: all of it is left over.
        operations::remove_all(&inbox)?;
        match self.transfer(&inbox, summary, observer) {
            Ok(receipt) => Ok(Received {
                receipt,
                target: self.target,
                inbox,
            }),
            Err(error) => {
                if !reached_destination(&inbox, &self.target, &self.context.id)
                    && operations::remove_all(&inbox).is_ok()
                {
                    remove_empty_inbox(&self.target, inbox);
                }
                Err(error)
            }
        }
    }

    fn transfer(
        &mut self,
        inbox: &Directory,
        summary: Summary,
        observer: &mut dyn FnMut(Phase, u64) -> io::Result<()>,
    ) -> io::Result<Receipt> {
        operations::begin_at(inbox, &self.target, &self.context)?;
        self.channel.check()?;
        write_message(
            &mut self.channel,
            &Approval {
                id: self.context.id.clone(),
                manifest_sha256: summary.manifest_sha256,
            },
        )?;
        self.channel.flush()?;
        let receipt = receive_payload(
            &mut Payload {
                inner: &mut self.channel,
                observer,
                bytes: 0,
                total: summary.bytes,
            },
            &self.manifest,
            inbox,
            &self.context.id,
        )?;
        observer(Phase::Finalizing, summary.bytes)?;
        self.channel.check()?;
        publish(
            inbox,
            &self.target,
            &self.context.name,
            &self.plan.selected,
            &receipt,
            &self.manifest,
            self.replace,
        )?;
        write_message(&mut self.channel, &receipt)?;
        self.channel.flush()?;
        let mut completed = [0; 7];
        self.channel.read_exact(&mut completed)?;
        require(&completed == b"copied\n", "source_not_completed")?;
        Ok(receipt)
    }
}

/// What earlier exports left in a destination and an export removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Leftovers {
    /// Exports stopped before their copy reached the folder.
    pub unfinished: usize,
    /// Exports whose copy is in the folder: they left only their records.
    pub finished: usize,
    /// Exports discarded on request: they left only a record that says so.
    pub discarded: usize,
}

/// A verified export, published in the destination. Its records stay, under
/// the inbox lock, until the command can report the export complete: when the
/// controller refuses to release the copy, status still has to find it.
pub struct Received {
    receipt: Receipt,
    target: Directory,
    inbox: Directory,
}

impl Received {
    pub fn receipt(&self) -> &Receipt {
        &self.receipt
    }

    /// Remove the export's records and its empty inbox. Call it only when
    /// nothing is left to confirm. If removal fails, the next export to this
    /// folder removes them.
    pub fn finish(self) -> Receipt {
        if operations::remove_all(&self.inbox).is_ok() {
            remove_empty_inbox(&self.target, self.inbox);
        }
        self.receipt
    }
}

impl std::fmt::Debug for Received {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Received")
            .field("receipt", &self.receipt)
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
impl PreparedDownload<Channel> {
    /// Any input on this descriptor, such as a byte from a signal handler,
    /// stops the export at its next read; receive then removes its staging.
    pub fn watch(&mut self, descriptor: std::os::fd::OwnedFd) {
        self.channel.watch(descriptor);
    }
}

/// The receiver's private folder inside an export destination.
const INBOX: &str = ".oblivion-transfers";

/// Whether this operation's verified copy was moved into the destination. Its
/// staging then holds only records, and no file content.
fn reached_destination(inbox: &Directory, target: &Directory, id: &str) -> bool {
    let publication = inbox.directory(id).and_then(|transaction| {
        let file = transaction.record("publication.json", 8192)?;
        serde_json::from_reader::<_, Publication>(file.take(8193))
            .map_err(|_| invalid("invalid_file_publication"))
    });
    publication.is_ok_and(|publication| {
        target
            .source(&publication.name)
            .and_then(|output| publication.source.matches(&output))
            .unwrap_or(false)
    })
}

/// Whether this operation published its copy: it marked the publication, or
/// its verified copy is in the destination.
fn finished(inbox: &Directory, target: &Directory, id: &str) -> bool {
    inbox
        .directory(id)
        .and_then(|transaction| transaction.record("published", 0))
        .is_ok()
        || reached_destination(inbox, target, id)
}

/// Take the inbox lock for an export. W-504: on Windows an inbox a crash
/// left empty, without its lock file, gets the file back first.
fn lock_inbox(inbox: &Directory) -> io::Result<()> {
    inbox.require_private()?;
    #[cfg(windows)]
    inbox.restore_lock()?;
    crate::lock_copy(inbox, "destination_busy")
}

/// W-504: opening the inbox fails for a moment while another export removes
/// it on Windows. The user is told the folder is busy, as when that export
/// holds the lock.
pub(super) fn busy(error: io::Error) -> io::Error {
    #[cfg(windows)]
    if crate::directory::removing(&error) {
        return invalid("destination_busy");
    }
    error
}

/// An empty inbox goes too, so the folder shows no trace of the export. Only
/// the inbox this export used is removed, never a folder put in its place.
/// The caller holds its lock and gives it up here.
fn remove_empty_inbox(target: &Directory, inbox: Directory) {
    #[cfg(unix)]
    {
        let same = match (target.directory(INBOX), inbox.identity()) {
            (Ok(current), Ok(inbox)) => current.identity().is_ok_and(|current| current == inbox),
            _ => false,
        };
        if same && target.remove_empty_directory(INBOX).is_ok() {
            let _ = target.sync();
        }
    }
    // W-504: on Windows the lock is a file in the inbox, so an empty inbox
    // still holds it. Closing the inbox frees the lock; remove_inbox then
    // takes the folder only if no other export has opened it since.
    #[cfg(windows)]
    {
        let Ok(identity) = inbox.identity() else {
            return;
        };
        let empty = inbox.names(2).is_ok_and(|names| names == [".lock"]);
        drop(inbox);
        if empty {
            let _ = target.remove_inbox(INBOX, &identity);
        }
    }
}

fn receive_payload(
    reader: &mut impl Read,
    manifest: &Manifest,
    inbox: &Directory,
    id: &str,
) -> io::Result<Receipt> {
    #[cfg(unix)]
    return crate::filesystem::receive_at(reader, manifest, inbox, id);
    #[cfg(windows)]
    return crate::windows_destination::receive_at(reader, manifest, inbox, id);
}

/// A personal backup receiver owns one empty local file. The peer can offer
/// only the fixed LUKS2 payload, never a local path or an archive to extract.
pub fn download_open_file<T: Transport>(
    channel: &mut T,
    mut file: std::fs::File,
    maximum: u64,
    id: &str,
) -> io::Result<Receipt> {
    use std::io::Seek;
    validate_id(id)?;
    require(
        (32 * 1024 * 1024..=crate::MAX_ENCRYPTED_VOLUME_BYTES).contains(&maximum),
        "invalid_backup_limit",
    )?;
    crate::local_file::verify_output(&file, true)?;
    let limits = Limits {
        entries: 1,
        bytes: maximum,
    };
    write_message(
        channel,
        &OfferRequest {
            id: id.into(),
            limits,
            paths: vec![crate::ENCRYPTED_VOLUME_NAME.into()],
        },
    )?;
    channel.flush()?;
    let manifest = Manifest::read(channel, limits)?;
    let [crate::Entry::File { path, size, sha256 }] = manifest.entries() else {
        return Err(invalid("invalid_backup_selection"));
    };
    require(
        path == crate::ENCRYPTED_VOLUME_NAME && *size >= 32 * 1024 * 1024,
        "invalid_backup_selection",
    )?;
    write_message(
        channel,
        &Approval {
            id: id.into(),
            manifest_sha256: manifest.sha256(),
        },
    )?;
    channel.flush()?;
    file.rewind()?;
    let mut magic = [0; 8];
    channel.read_exact(&mut magic)?;
    require(
        &magic == b"LUKS\xba\xbe\x00\x02",
        "invalid_encrypted_volume",
    )?;
    let mut content = io::Cursor::new(magic).chain((&mut *channel).take(*size - 8));
    require(
        crate::copy_hash(&mut content, &mut file, *size)? == *sha256,
        "content_changed",
    )?;
    let mut end = [0; 8];
    channel.read_exact(&mut end)?;
    require(&end == crate::END, "invalid_transfer_end")?;
    file.sync_all()?;
    channel.check()?;
    let receipt = Receipt {
        id: id.into(),
        manifest_sha256: manifest.sha256(),
        entries: 1,
        bytes: *size,
    };
    write_message(channel, &receipt)?;
    channel.flush()?;
    let mut copied = [0; 7];
    channel.read_exact(&mut copied)?;
    require(&copied == b"copied\n", "source_not_completed")?;
    Ok(receipt)
}

/// Publication never replaces a file unless the person chose replace before
/// review. Say so before the payload is sent, so a repeated copy neither runs
/// for nothing nor leaves a second private copy.
fn require_free_name(target: &Directory, name: &str) -> io::Result<()> {
    match target.source(name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(invalid("destination_exists")),
    }
}

fn require_destination_available(
    target: &Directory,
    name: &str,
    manifest: &Manifest,
    plan: &Plan,
    replace: bool,
) -> io::Result<()> {
    match target.source(name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(existing) => {
            require(replace, "destination_exists")?;
            require(!existing.metadata()?.is_dir(), "destination_exists")?;
            let selected_file = plan.mappings.len() == 1
                && manifest
                    .entries()
                    .first()
                    .is_some_and(|entry| entry.path() == plan.selected.as_str() && matches!(entry, crate::Entry::File { .. }));
            require(selected_file, "destination_replace_not_file")?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn require_root_file(manifest: &Manifest, selected: &str) -> io::Result<()> {
    require(
        manifest
            .entries()
            .first()
            .is_some_and(|entry| entry.path() == selected && matches!(entry, crate::Entry::File { .. })),
        "destination_replace_not_file",
    )
}

/// The local launcher chooses both roots, name and ceiling. The peer supplies
/// only one declared top-level file/directory, never an archive to extract.
#[cfg(unix)]
pub fn receive_directory<T: Transport>(
    channel: &mut T,
    inbox: &Path,
    target: &Path,
    context: &crate::native_files::Context,
) -> io::Result<Receipt> {
    receive_directory_with_replace(channel, inbox, target, context, false)
}

/// Import receiver with an explicit conflict choice. With `replace`, only an
/// existing regular file may be replaced by an incoming regular file.
#[cfg(unix)]
pub fn receive_directory_with_replace<T: Transport>(
    channel: &mut T,
    inbox: &Path,
    target: &Path,
    context: &crate::native_files::Context,
    replace: bool,
) -> io::Result<Receipt> {
    let name = context.name.as_str();
    let limits = Limits {
        entries: crate::MAX_ENTRIES,
        bytes: crate::MAX_DOCUMENT_BYTES,
    };
    validate_name(name)?;
    let guard = Directory::open(inbox)?;
    guard.require_private()?;
    crate::lock_copy(&guard, "copy_in_progress")?;
    let target = Directory::open(target)?;
    target.require_destination()?;
    operations::require_active(&guard, &target, context)?;
    let request: ReceiveRequest = read_message(channel, 1024)?;
    validate_id(&request.approval.id)?;
    require(request.approval.id == context.id, "file_operation_changed")?;
    require(
        request.limits.entries <= limits.entries && request.limits.bytes <= limits.bytes,
        "transfer_limit",
    )?;
    let manifest = Manifest::read(channel, request.limits)?;
    require(
        manifest.sha256() == request.approval.manifest_sha256,
        "offer_not_approved",
    )?;
    let selected = manifest.entries()[0].path().to_owned();
    require(!selected.contains('/'), "invalid_source_selection")?;
    require_selection(&manifest, &selected)?;
    if replace {
        match target.source(name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(existing) => {
                require(!existing.metadata()?.is_dir(), "destination_exists")?;
                require_root_file(&manifest, &selected)?;
            }
            Err(error) => return Err(error),
        }
    } else {
        require_free_name(&target, name)?;
    }
    // Reject an import that already exceeds its staging filesystem before the
    // sender starts writing to the virtio channel.
    let free = guard.free_space()?;
    if manifest.bytes() > free {
        // The sender tells the person how much is free.
        channel.write_all(&copy_protocol::destination_full(free))?;
        channel.flush()?;
        return Err(invalid("insufficient_destination_space"));
    }
    channel.write_all(b"receive\n")?;
    let receipt = crate::filesystem::receive_at(channel, &manifest, &guard, &request.approval.id)?;
    channel.check()?;
    publish(&guard, &target, name, &selected, &receipt, &manifest, replace)?;
    write_message(channel, &receipt)?;
    Ok(receipt)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    name: String,
    selected: String,
    source: FileIdentity,
    replace: bool,
}

/// Finish only the verified operation's publication under its inbox lock.
fn recover_directory_locked(
    guard: &Directory,
    target: &Directory,
    id: &str,
) -> io::Result<Receipt> {
    let transaction = guard.directory(id)?;
    let publication: Publication =
        serde_json::from_reader(transaction.record("publication.json", 8192)?.take(8192))
            .map_err(|_| invalid("invalid_publication"))?;
    validate_name(&publication.name)?;
    validate_path(&publication.selected)?;
    let receipt: Receipt =
        serde_json::from_reader(transaction.record("receipt.json", 1024)?.take(1024))
            .map_err(|_| invalid("invalid_receipt"))?;
    require(receipt.id == id, "invalid_receipt")?;
    let manifest = Manifest::read(
        &mut transaction.record("manifest.bin", 8 * 1024 * 1024 + 12)?,
        Limits {
            entries: crate::MAX_ENTRIES,
            bytes: crate::MAX_DOCUMENT_BYTES,
        },
    )?;
    verify_receipt(&receipt, id, &manifest)?;
    require_selection(&manifest, &publication.selected)?;
    // A recovered private receive can have waited while its source agent was
    // running. Recheck the actual private bytes before publication. An already
    // moved/published working tree is intentionally editable and never rehashed.
    if let Ok(parent) = selected_parent(&transaction, &publication.selected) {
        if let Ok(file) = parent.source(
            publication
                .selected
                .rsplit('/')
                .next()
                .ok_or_else(|| invalid("invalid_selection"))?,
        ) {
            require(publication.source.matches(&file)?, "publication_changed")?;
            require(
                staged_digest(&transaction, &publication.selected)? == manifest.sha256(),
                "publication_changed",
            )?;
        }
    }
    finish_publication(&transaction, target, &publication)?;
    Ok(receipt)
}

fn publish(
    inbox: &Directory,
    target: &Directory,
    name: &str,
    selected: &str,
    receipt: &Receipt,
    manifest: &Manifest,
    replace: bool,
) -> io::Result<()> {
    let transaction = inbox.directory(&receipt.id)?;
    let mut offer = transaction.create_file("manifest.pending")?;
    manifest.write(&mut offer)?;
    offer.sync_all()?;
    transaction.rename("manifest.pending", "manifest.bin")?;
    transaction.sync()?;
    let parent = selected_parent(&transaction, selected)?;
    let file = parent.source(
        selected
            .rsplit('/')
            .next()
            .ok_or_else(|| invalid("invalid_selection"))?,
    )?;
    let publication = Publication {
        name: name.to_owned(),
        selected: selected.to_owned(),
        source: FileIdentity::of(&file)?,
        replace,
    };
    let mut record = transaction.create_file("publication.pending")?;
    serde_json::to_writer(&mut record, &publication).map_err(|_| invalid("invalid_publication"))?;
    record.sync_all()?;
    transaction.rename("publication.pending", "publication.json")?;
    transaction.sync()?;
    drop(file);
    finish_publication(&transaction, target, &publication)
}

fn finish_publication(
    transaction: &Directory,
    target: &Directory,
    publication: &Publication,
) -> io::Result<()> {
    target.require_destination()?;
    let current = target.source(&publication.name);
    match current {
        Ok(file) => {
            if target.same_device(&file)? && publication.source.matches(&file)? {
                // A recovered operation already published this exact inode.
            } else {
                require(publication.replace, "destination_exists")?;
                require(!file.metadata()?.is_dir(), "destination_exists")?;
                drop(file);
                let parent = selected_parent(transaction, &publication.selected)?;
                let selected = publication
                    .selected
                    .rsplit('/')
                    .next()
                    .ok_or_else(|| invalid("invalid_selection"))?;
                let staged = parent.source(selected)?;
                require(
                    target.same_device(&staged)? && publication.source.matches(&staged)?,
                    "publication_changed",
                )?;
                drop(staged);
                parent.move_replace_file(selected, target, &publication.name, &publication.source)?;
                parent.sync()?;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = selected_parent(transaction, &publication.selected)?;
            let selected = publication
                .selected
                .rsplit('/')
                .next()
                .ok_or_else(|| invalid("invalid_selection"))?;
            let file = parent.source(selected)?;
            require(
                target.same_device(&file)? && publication.source.matches(&file)?,
                "publication_changed",
            )?;
            drop(file);
            parent.move_exclusive(selected, target, &publication.name, &publication.source)?;
            parent.sync()?;
        }
        Err(error) => return Err(error),
    }
    target.sync()?;
    match transaction.create_file("published") {
        Ok(file) => file.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    transaction.sync()
}

fn staged_digest(transaction: &Directory, selected: &str) -> io::Result<String> {
    let root = transaction.directory("files")?;
    let paths = [selected.to_owned()];
    let limits = Limits {
        entries: crate::MAX_ENTRIES,
        bytes: crate::MAX_DOCUMENT_BYTES,
    };
    #[cfg(unix)]
    return Ok(Selection::prepare_at(root, &paths, limits)?
        .manifest()
        .sha256());
    #[cfg(windows)]
    return Ok(crate::windows_source::SourceSelection::manifest_at(
        &root,
        &paths,
        limits,
        &mut || Ok(()),
    )?
    .sha256());
}

fn selected_parent(transaction: &Directory, selected: &str) -> io::Result<Directory> {
    let mut components = selected.split('/').collect::<Vec<_>>();
    components
        .pop()
        .ok_or_else(|| invalid("invalid_selection"))?;
    components
        .into_iter()
        .try_fold(transaction.directory("files")?, |parent, component| {
            parent.directory(component)
        })
}

fn request_selection(
    source: &mut impl Transport,
    selected: &[String],
    id: &str,
    selection_plan: fn(&[String], &SelectionOffer) -> io::Result<Plan>,
) -> io::Result<(Manifest, Plan)> {
    let limits = Limits {
        entries: crate::MAX_ENTRIES,
        bytes: crate::MAX_DOCUMENT_BYTES,
    };
    source.check()?;
    write_message(
        source,
        &OfferRequest {
            id: id.into(),
            limits,
            paths: selected.to_vec(),
        },
    )?;
    source.flush()?;
    let offer = read_message(source, 64 * 1024)?;
    let plan = selection_plan(selected, &offer)?;
    let manifest = Manifest::read(source, limits)?;
    require_collection(&manifest, &plan, &offer.directories)?;
    Ok((manifest, plan))
}

/// Both the native receiver and the media relay verify the source's path-free
/// plan against the exact requested document selection before approving bytes.
pub(crate) fn selection_plan(selected: &[String], offer: &SelectionOffer) -> io::Result<Plan> {
    require_document_paths(selected)?;
    plan_from_offer(selected, offer, Plan::new)
}

fn require_document_paths(selected: &[String]) -> io::Result<()> {
    for path in selected {
        validate_path(path)?;
        require(
            matches!(path.split('/').next(), Some("workspace" | "imports")),
            "invalid_document_selection",
        )?;
    }
    Ok(())
}

fn plan_from_offer(
    selected: &[String],
    offer: &SelectionOffer,
    plan: fn(&[Input]) -> io::Result<Plan>,
) -> io::Result<Plan> {
    require(
        offer.directories.len() == selected.len(),
        "invalid_selection_offer",
    )?;
    let plan = plan(
        &selected
            .iter()
            .zip(&offer.directories)
            .map(|(path, directory)| Input {
                path: path.clone(),
                directory: *directory,
            })
            .collect::<Vec<_>>(),
    )?;
    require(plan == offer.plan, "selection_changed")?;
    Ok(plan)
}

pub(crate) fn require_collection(
    manifest: &Manifest,
    plan: &Plan,
    directories: &[bool],
) -> io::Result<()> {
    require_selection(manifest, &plan.selected)?;
    let roots = plan
        .mappings
        .iter()
        .filter_map(|mapping| {
            plan.manifest_path(mapping.input_index)
                .map(|path| (mapping.input_index, path))
        })
        .collect::<Vec<_>>();
    for (index, path) in &roots {
        let entry = manifest
            .entries()
            .iter()
            .find(|entry| entry.path() == path)
            .ok_or_else(|| invalid("selection_missing"))?;
        require(
            matches!(entry, crate::Entry::Directory { .. }) == directories[*index],
            "selection_changed",
        )?;
    }
    for entry in manifest.entries() {
        let wrapper = plan.mappings.len() > 1
            && entry.path() == plan.selected
            && matches!(entry, crate::Entry::Directory { .. });
        require(
            wrapper
                || roots.iter().any(|(_, path)| {
                    entry.path() == path
                        || entry
                            .path()
                            .strip_prefix(path)
                            .is_some_and(|suffix| suffix.starts_with('/'))
                }),
            "selection_expanded",
        )?;
    }
    Ok(())
}

fn require_selection(manifest: &Manifest, selected: &str) -> io::Result<()> {
    require(
        manifest
            .entries()
            .iter()
            .any(|entry| entry.path() == selected),
        "selection_missing",
    )?;
    for entry in manifest.entries() {
        let ancestor = selected
            .strip_prefix(entry.path())
            .is_some_and(|tail| tail.starts_with('/'));
        let descendant = entry
            .path()
            .strip_prefix(selected)
            .is_some_and(|tail| tail.starts_with('/'));
        require(
            entry.path() == selected || ancestor || descendant,
            "selection_expanded",
        )?;
    }
    Ok(())
}

fn validate_name(name: &str) -> io::Result<()> {
    validate_path(name)?;
    require(!name.contains('/'), "invalid_destination_name")
}
