use oblivion_cli::controller::{Call, Controller};
use oblivion_cli::file_copy::{CopyCommand, CopyInput};
use oblivion_cli::files;
use oblivion_host::autolock::Opening;
use oblivion_host::{control, scope};
use oblivion_transfer::channel::Channel;
use oblivion_transfer::native_file_events::{Identity, Outcome, Phase, Summary};
use oblivion_transfer::native_files::{
    Action, Context, Direction, Request, Status, TransfersPage, TransfersQuery,
};
use oblivion_transfer::selection::{self, Plan};
use oblivion_transfer::stream::{PreparedDownload, PreparedMediaExport, PreparedMediaImport, PreparedUpload, Received};
use oblivion_transfer::{stream, Receipt};
use serde_json::json;
use std::fs::File;
use std::io::IsTerminal;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::time::Instant;

pub fn inspect(command: files::Command) -> control::Result<i32> {
    let command = match command.into_usb() {
        Ok(command) => return super::live_media_commands::operations(command),
        Err(command) => command,
    };
    files::execute(
        &mut NativeFiles(control::Client::new()),
        command,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    )
}

struct NativeFiles(control::Client);
impl Controller for NativeFiles {
    type Slot = scope::Slot;
    fn request(&mut self, call: Call<'_, Self::Slot>) -> control::Result<String> {
        self.0.request(call)
    }
}
impl files::Backend for NativeFiles {
    fn transfers(
        &mut self,
        opening: &Opening,
        query: &TransfersQuery,
        destination: Option<&str>,
    ) -> control::Result<TransfersPage> {
        if let Some(destination) = destination {
            let destination = Path::new(destination).canonicalize()?;
            return Ok(stream::operations::inventory(
                &destination.join(".oblivion-transfers"),
                &destination,
                query,
            )?);
        }
        scope::within(opening.slot, || {
            file_query(
                opening,
                &Request::Transfers {
                    safe_id: query.safe_id.clone(),
                    opening: query.opening.clone(),
                    after: query.after.clone(),
                    limit: query.limit,
                },
            )
        })
    }
    fn manage(
        &mut self,
        opening: &Opening,
        operation: &str,
        action: Action,
        destination: Option<&str>,
    ) -> control::Result<Status> {
        if let Some(destination) = destination {
            let destination = Path::new(destination).canonicalize()?;
            return Ok(stream::operations::manage(
                &destination.join(".oblivion-transfers"),
                &destination,
                operation,
                &opening.safe_id,
                &opening.nonce,
                Direction::Export,
                action,
            )?);
        }
        let request = match action {
            Action::Status => Request::Status {
                id: operation.into(),
                safe_id: opening.safe_id.clone(),
                opening: opening.nonce.clone(),
            },
            Action::Recover => Request::Recover {
                id: operation.into(),
                safe_id: opening.safe_id.clone(),
                opening: opening.nonce.clone(),
            },
            Action::Discard => Request::Discard {
                id: operation.into(),
                safe_id: opening.safe_id.clone(),
                opening: opening.nonce.clone(),
            },
        };
        scope::within(opening.slot, || file_query(opening, &request))
    }
}

pub fn run(command: CopyCommand) -> control::Result<i32> {
    let CopyCommand {
        safe,
        name,
        selection,
        operation_id,
        expected_opening,
        events_output,
        confirmed,
    } = command;
    let exporting = matches!(&selection, CopyInput::Download { .. } | CopyInput::MediaExport { .. });
    let selection = match selection {
        CopyInput::MediaImport { device, sources } => CopySelection::MediaImport { device, sources },
        CopyInput::MediaExport { device, selected } => CopySelection::MediaExport { device, selected },
        CopyInput::Upload(sources) => {
            let sources = sources
                .iter()
                .map(std::path::absolute)
                .collect::<std::io::Result<Vec<_>>>()?;
            selection::validate_paths(
                &sources
                    .iter()
                    .map(|path| {
                        path.to_str()
                            .map(str::to_owned)
                            .ok_or("Source paths must be UTF-8")
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            )?;
            CopySelection::Upload(sources)
        }
        CopyInput::Download {
            selected,
            destination,
        } => CopySelection::Download {
            selected,
            destination: Path::new(&destination).canonicalize()?,
        },
    };
    let mut controller = control::Client::new();
    let target = files::target(&mut controller, &safe)?;
    let opening = files::opening(&mut controller, &target, expected_opening.as_deref())?;
    let id = target.safe_id().to_owned();
    let operation_id = match operation_id {
        Some(id) => id,
        None => {
            let mut random = [0; 16];
            File::open("/dev/urandom")?.read_exact(&mut random)?;
            random.iter().map(|byte| format!("{byte:02x}")).collect()
        }
    };
    let destination_name = if matches!(&selection, CopySelection::MediaExport { .. }) {
        format!("Oblivion-{operation_id}")
    } else {
        selection.name(name.as_deref())?
    };
    let context = Context {
        id: operation_id,
        safe_id: id.clone(),
        opening: opening.nonce.clone(),
        direction: if exporting {
            Direction::Export
        } else {
            Direction::Import
        },
        name: destination_name,
    };
    context.validate()?;
    if matches!(&selection, CopySelection::MediaExport { .. }) {
        eprintln!("File operation {}. The destination folder on USB is /{}/files.", context.id, context.name);
    } else {
        eprintln!(
        "File operation {}. Inspect with oblivion files status --safe {} --operation {}{}",
        context.id,
        id,
        context.id,
        status_destination(&selection)
        );
    }
    if !events_output && !confirmed && !std::io::stdin().is_terminal() {
        return Err("A file copy needs review in a terminal, --yes for an explicit unattended copy, or --events for the manager".into());
    }
    scope::within(target.slot(), || {
        copy(opening, context, selection, events_output, confirmed)
    })
}

enum CopySelection {
    Upload(Vec<PathBuf>),
    MediaImport { device: String, sources: Vec<String> },
    MediaExport { device: String, selected: Vec<String> },
    Download {
        selected: Vec<String>,
        destination: PathBuf,
    },
}

impl CopySelection {
    fn name(&self, requested: Option<&str>) -> control::Result<String> {
        let first = match self {
            Self::Upload(sources) if sources.len() == 1 => {
                sources[0].file_name().and_then(|name| name.to_str())
            }
            Self::MediaImport { sources, .. } if sources.len() == 1 => sources[0].rsplit('/').next(),
            Self::Download { selected, .. } if selected.len() == 1 => {
                selected[0].rsplit('/').next()
            }
            _ => None,
        };
        let name = requested
            .or(first)
            .ok_or("Choose a collection name with --name when selecting multiple paths")?;
        // Publication names preserve the user's native spelling. NFC is an
        // alias rule inside the transfer plan, not a rule for this pathname.
        oblivion_transfer::native_files::validate_name(name)
            .map_err(|_| "Choose a valid destination name with --name")?;
        Ok(name.into())
    }
}

enum PreparedCopy {
    Upload(PreparedUpload),
    MediaImport(PreparedMediaImport<Channel>),
    MediaExport(PreparedMediaExport<Channel>),
    Download(PreparedDownload<Channel>),
}

impl PreparedCopy {
    fn plan(&self) -> &Plan {
        match self {
            Self::Upload(prepared) => prepared.plan(),
            Self::MediaImport(prepared) => prepared.plan(),
            Self::MediaExport(prepared) => prepared.plan(),
            Self::Download(prepared) => prepared.plan(),
        }
    }
    fn summary(&self) -> std::io::Result<Summary> {
        match self {
            Self::Upload(prepared) => prepared.summary(),
            Self::MediaImport(prepared) => prepared.summary(),
            Self::MediaExport(prepared) => prepared.summary(),
            Self::Download(prepared) => prepared.summary(),
        }
    }
}

enum Copied {
    Complete(Receipt),
    /// An export keeps its records until the command can report it complete.
    Exported(Received),
    Cancelled,
    /// A signal stopped an export after approval.
    Stopped,
}

static STOP_PIPE: AtomicI32 = AtomicI32::new(-1);
/// Tests that raise signals take turns: the handlers and the pipe are global.
#[cfg(test)]
pub(crate) static SIGNAL_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

/// The first signal asks the export to stop. It removes its staged plaintext
/// before it returns, in about a tenth of a second, so further signals change
/// nothing until then: a script's process group, a logout or a closed
/// terminal often sends two at once. Afterwards they take their usual effect.
extern "C" fn stop_export(_: libc::c_int) {
    if STOP_REQUESTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let descriptor = STOP_PIPE.load(Ordering::SeqCst);
    if descriptor >= 0 {
        unsafe { libc::write(descriptor, b"x".as_ptr().cast(), 1) };
    }
}

const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

pub(crate) struct StopSignals {
    read: OwnedFd,
    write: OwnedFd,
    previous: Vec<libc::sighandler_t>,
}

impl StopSignals {
    pub(crate) fn install() -> std::io::Result<Self> {
        let mut descriptors = [-1; 2];
        if unsafe { libc::pipe(descriptors.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(descriptors[0]), OwnedFd::from_raw_fd(descriptors[1])) };
        for (descriptor, flags) in [(&read, 0), (&write, libc::O_NONBLOCK)] {
            if unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0
                || unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFL, flags) } != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        STOP_REQUESTED.store(false, Ordering::SeqCst);
        STOP_PIPE.store(write.as_raw_fd(), Ordering::SeqCst);
        let previous = STOP_SIGNALS
            .iter()
            .map(|value| unsafe { libc::signal(*value, stop_export as *const () as libc::sighandler_t) })
            .collect();
        Ok(Self { read, write, previous })
    }

    pub(crate) fn watch(&self) -> std::io::Result<OwnedFd> {
        self.read.try_clone()
    }

    /// Whether a signal came since install.
    pub(crate) fn requested(&self) -> bool {
        STOP_REQUESTED.load(Ordering::SeqCst)
    }

    /// Put the earlier handlers back and say whether a signal came.
    pub(crate) fn restore(self) -> bool {
        for (value, handler) in STOP_SIGNALS.iter().zip(&self.previous) {
            unsafe { libc::signal(*value, *handler) };
        }
        STOP_PIPE.store(-1, Ordering::SeqCst);
        drop(self.write);
        STOP_REQUESTED.load(Ordering::SeqCst)
    }
}

/// The folder an export's status is read from, as the hint shows it.
fn status_destination(selection: &CopySelection) -> String {
    match selection {
        CopySelection::Download { destination, .. } => format!(
            " --destination {}",
            oblivion_cli::file_review::shown(&destination.to_string_lossy())
        ),
        _ => String::new(),
    }
}

fn leftovers_removed(count: usize, destination: &Path) -> String {
    let what = if count == 1 { "an earlier export".to_string() } else { format!("{count} earlier exports") };
    format!(
        "Oblivion removed unfinished files that {what} left in {}. That export was stopped before it finished.",
        destination.join(".oblivion-transfers").display()
    )
}

/// What a person needs to know after an export that did not finish. It looks
/// at the destination itself, so it never claims a removal that failed.
fn export_outcome(destination: &Path, name: &str, operation: &str) -> String {
    let published = destination.join(name);
    if std::fs::symlink_metadata(&published).is_ok() {
        return format!(
            "{} exists. Check it with oblivion files status before you use it.",
            published.display()
        );
    }
    let inbox = destination.join(".oblivion-transfers");
    if [
        inbox.join(operation),
        inbox.join("operations").join(operation),
    ]
    .iter()
    .any(|path| std::fs::symlink_metadata(path).is_ok())
    {
        return format!(
            "Nothing was exported, but Oblivion could not remove the unfinished files in {}. Delete that folder, or export to the same folder again, which removes them.",
            inbox.display()
        );
    }
    "Nothing was exported. Oblivion removed the unfinished files.".into()
}

fn copy(
    opening: Opening,
    context: Context,
    selection: CopySelection,
    events_output: bool,
    confirmed: bool,
) -> control::Result<i32> {
    let mut events = events_output
        .then(|| {
            super::file_events::Control::stdio(
                Identity {
                    operation_id: context.id.clone(),
                    safe_id: context.safe_id.clone(),
                    opening: context.opening.clone(),
                },
                context.direction,
                context.name.clone(),
            )
        })
        .transpose()?;
    // Retain the exact client even if its request or source preparation fails.
    // Dropping its private lease is the last-resort revocation on process death.
    let mut attachment = None;
    let mut media = None;
    let mut media_started = false;
    // An export that stopped during the copy leaves its stream unread.
    let mut unfinished = false;
    let result = (|| -> control::Result<Copied> {
        let prepared = match &selection {
            CopySelection::Upload(sources) => PreparedCopy::Upload(PreparedUpload::prepare(
                sources,
                context.clone(),
                &mut || {
                    events
                        .as_ref()
                        .map_or(Ok(()), super::file_events::Control::check)
                },
            )?),
            CopySelection::MediaImport { device, sources } => {
                media_started = true;
                let watch = events.as_ref().map(super::file_events::Control::watch).transpose()?;
                let source = super::live_media_commands::Attachment::open(&opening, device, oblivion_wire::live_media::Direction::Import,
                    watch.as_ref().map(OwnedFd::try_clone).transpose()?)?;
                let mut channel = source.channel(Duration::from_secs(15 * 60))?;
                media = Some(source);
                if let Some(watch) = watch {
                    channel.watch(watch);
                }
                PreparedCopy::MediaImport(PreparedMediaImport::prepare(channel, sources, context.clone())?)
            }
            CopySelection::MediaExport { selected, .. } => {
                let channel = file_channel(
                    &opening,
                    &json!({"operation":"export"}),
                    events.as_ref().map(super::file_events::Control::watch).transpose()?,
                    &mut attachment,
                )?;
                PreparedCopy::MediaExport(PreparedMediaExport::prepare(channel, selected, context.clone())?)
            }
            CopySelection::Download {
                selected,
                destination,
            } => {
                let channel = file_channel(
                    &opening,
                    &json!({"operation":"export"}),
                    events
                        .as_ref()
                        .map(super::file_events::Control::watch)
                        .transpose()?,
                    &mut attachment,
                )?;
                PreparedCopy::Download(PreparedDownload::prepare(
                    channel,
                    selected,
                    destination,
                    context.clone(),
                )?)
            }
        };
        let summary = prepared.summary()?;
        let digest = summary.manifest_sha256.clone();
        if let Some(events) = &mut events {
            events.plan(prepared.plan())?;
            events.review(summary.clone())?;
            if !events.wait_approval()? {
                return Ok(Copied::Cancelled);
            }
        } else if !review(&context, &summary, &selection, prepared.plan(), confirmed)? {
            return Ok(Copied::Cancelled);
        }
        let watch = events
            .as_ref()
            .map(super::file_events::Control::watch)
            .transpose()?;
        if let Some(events) = &events {
            events.check()?;
        }
        let mut last_progress = None;
        let mut observer = |phase, bytes| {
            if let Some(events) = &mut events {
                return events.progress(phase, bytes);
            }
            console_progress(phase, bytes, summary.bytes, &mut last_progress)
        };
        let mut import = |watch| {
            // Only a reviewed manifest can acquire the import destination.
            let request = Request::Import {
                id: context.id.clone(),
                safe_id: context.safe_id.clone(),
                opening: context.opening.clone(),
                name: context.name.clone(),
            };
            file_channel(&opening, &request, watch, &mut attachment)
        };
        let receipt = match prepared {
            PreparedCopy::Upload(prepared) => prepared.send(&mut import(watch)?, &digest, &mut observer)?,
            PreparedCopy::MediaImport(prepared) => prepared.send(&mut import(watch)?, &digest, &mut observer)?,
            PreparedCopy::MediaExport(prepared) => {
                let CopySelection::MediaExport { device, .. } = &selection else { unreachable!() };
                // The privileged writable attachment starts only after the
                // digest reviewed above was approved for this exact selection.
                media_started = true;
                let target = super::live_media_commands::Attachment::open(&opening, device, oblivion_wire::live_media::Direction::Export,
                    watch.as_ref().map(OwnedFd::try_clone).transpose()?)?;
                let mut channel = target.channel(Duration::from_secs(15 * 60))?;
                media = Some(target);
                if let Some(watch) = watch {
                    channel.watch(watch);
                }
                prepared.send(&mut channel, &digest, &mut observer)?
            }
            PreparedCopy::Download(mut prepared) => {
                let CopySelection::Download { destination, .. } = &selection else { unreachable!() };
                let removed = prepared.remove_leftovers()?;
                if removed > 0 {
                    eprintln!("{}", leftovers_removed(removed, destination));
                }
                // Ctrl-C, a closed terminal or a stop from the manager ends the
                // copy at its next read, and receive removes what it staged.
                let stop = StopSignals::install()?;
                prepared.watch(stop.watch()?);
                let result = prepared.receive(&digest, &mut observer);
                let stopped = stop.restore();
                unfinished = result.is_err();
                return match result {
                    Ok(received) => Ok(Copied::Exported(received)),
                    Err(_) if stopped => Ok(Copied::Stopped),
                    Err(error) => Err(error.into()),
                };
            }
        };
        Ok(Copied::Complete(receipt))
    })();
    let media_cleanup = media.map(super::live_media_commands::Attachment::finish).transpose();
    let media_confirmed = !media_started || media_cleanup.as_ref().is_ok_and(Option::is_some);
    let result = media_cleanup.and(result);
    let released = end_attachment(attachment, unfinished, |client| {
        control::release_agent(client, &opening.safe_id)
    });
    if let Some(events) = &mut events {
        let outcome = if released.is_ok() && media_confirmed {
            match &result {
                Ok(Copied::Complete(_) | Copied::Exported(_)) if events.check().is_ok() => Outcome::Completed,
                Ok(Copied::Cancelled) => Outcome::CancelledBeforeCopy,
                Err(_) if events.cancelled_before_copy() => Outcome::CancelledBeforeCopy,
                _ => Outcome::Interrupted,
            }
        } else {
            Outcome::Interrupted
        };
        // Events stay path-free. The manager reads the reason from stderr.
        if let (Err(error), CopySelection::Download { destination, .. }) = (&result, &selection)
            && let Some(reason) =
                not_writable(error.as_ref(), destination, &context.name, &context.id)
        {
            eprintln!("Oblivion: {reason}");
        } else if let Some(reason) = result.as_ref().err().and_then(|error| explained(error.as_ref())) {
            eprintln!("Oblivion: {reason}");
        } else if let (Err(_) | Ok(Copied::Stopped), CopySelection::Download { destination, .. }) = (&result, &selection) {
            eprintln!(
                "Oblivion: The export stopped. {}",
                export_outcome(destination, &context.name, &context.id)
            );
        }
        let (receipt, received) = match result {
            Ok(Copied::Complete(receipt)) if outcome == Outcome::Completed => (Some(receipt), None),
            Ok(Copied::Exported(received)) if outcome == Outcome::Completed => (Some(received.receipt().clone()), Some(received)),
            _ => (None, None),
        };
        if let Err(error) = events.finish(outcome, receipt) {
            if outcome != Outcome::Completed {
                return Err(error.into());
            }
            // Cancellation can arrive while releasing the owned attachment.
            // A rejected completion still gets one interrupted-outcome attempt.
            events.finish(Outcome::Interrupted, None)?;
            return Ok(1);
        }
        // The manager holds the receipt now. The destination needs no record.
        if let Some(received) = received {
            received.finish();
        }
        return Ok(match outcome {
            Outcome::Completed => 0,
            Outcome::CancelledBeforeCopy => 130,
            Outcome::Interrupted => 1,
        });
    }
    eprintln!();
    let recovery = match &selection {
        CopySelection::MediaExport { .. } => "Check the USB operation folder and removal status before retrying.".into(),
        CopySelection::Download { destination, .. } => {
            export_outcome(destination, &context.name, &context.id)
        }
        _ => "Inspect the receiver's recorded status before retrying.".to_string(),
    };
    if let (Err(cleanup), Err(_), CopySelection::Upload(_) | CopySelection::MediaImport { .. }) = (&released, &result, &selection)
        && let Some(cut) = files::import_cut_by_lock(&cleanup.to_string(), &context.safe_id, &context.id)
    {
        return Err(cut.into());
    }
    // A refused release keeps an export's records, so its status shows the copy.
    released.map_err(|error| format!("File operation {} cleanup could not be confirmed ({error}). {recovery}", context.id))?;
    // An export that stopped before its copy reached the destination knows
    // its outcome: nothing was exported.
    let known = unfinished
        && matches!(&selection, CopySelection::Download { destination, .. }
            if std::fs::symlink_metadata(destination.join(&context.name)).is_err());
    match result.map_err(|error| {
        let refused = match &selection {
            CopySelection::Download { destination, .. } => {
                not_writable(error.as_ref(), destination, &context.name, &context.id)
            }
            _ => None,
        };
        refused.or_else(|| explained(error.as_ref())).unwrap_or_else(|| {
            let what = if known {
                "stopped"
            } else {
                "outcome could not be confirmed"
            };
            format!("File operation {} {what} ({error}). {recovery}", context.id)
        })
    })? {
        Copied::Complete(receipt) => { println!("{}", files::completed(&receipt, std::io::stdout().is_terminal())?); Ok(0) },
        Copied::Exported(received) => { println!("{}", files::completed(&received.finish(), std::io::stdout().is_terminal())?); Ok(0) },
        Copied::Cancelled => { eprintln!("Cancelled before copying."); Ok(130) },
        Copied::Stopped => {
            let CopySelection::Download { destination, .. } = &selection else { unreachable!() };
            eprintln!(
                "Export stopped. {}",
                export_outcome(destination, &context.name, &context.id)
            );
            Ok(130)
        }
    }
}

/// Close the copy's file attachment. A copy that finished asks the controller
/// to release it and waits for the answer before closing.
///
/// An export stopped during the copy closes it at once instead. The Safe may
/// still be sending what nobody will read; on macOS that held up the
/// controller's replies, this release's included, until the attachment
/// closed, so Ctrl-C waited two minutes. Closing is enough: the controller
/// releases a closed attachment by itself.
fn end_attachment(
    attachment: Option<(UnixStream, String)>,
    unfinished: bool,
    release: impl FnOnce(&str) -> control::Result<()>,
) -> control::Result<()> {
    let Some((lease, client)) = attachment else {
        return Ok(());
    };
    if unfinished {
        drop(lease);
        return Ok(());
    }
    let result = release(&client);
    drop(lease);
    result
}

/// The reason for a copy that published nothing.
/// An export that this computer did not let Oblivion write: say why, and
/// what the destination holds now.
fn not_writable(
    error: &(dyn std::error::Error + 'static),
    destination: &Path,
    name: &str,
    operation: &str,
) -> Option<String> {
    let refused = error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        matches!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
        )
    });
    refused.then(|| {
        format!(
            "Oblivion cannot write to {}: this computer does not allow it. {} Choose a folder you can write to, such as Downloads. (destination_not_writable)",
            destination.display(),
            export_outcome(destination, name, operation)
        )
    })
}

fn explained(error: &(dyn std::error::Error + 'static)) -> Option<String> {
    let missing = error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    let reason = if missing { "source_not_found".into() } else { error.to_string() };
    oblivion_cli::explain::file_copy(&reason)
}

fn file_channel(
    opening: &Opening,
    request: &impl serde::Serialize,
    watch: Option<OwnedFd>,
    attachment: &mut Option<(UnixStream, String)>,
) -> control::Result<Channel> {
    let (connection, lease, client) = control::attach_file(opening)?;
    *attachment = Some((lease, client));
    let mut channel = Channel::new(
        File::from(OwnedFd::from(connection)),
        Duration::from_secs(3600),
    )?;
    if let Some(watch) = watch {
        channel.watch(watch);
    }
    let request = serde_json::to_vec(request)?;
    channel.write_all(&(request.len() as u32).to_be_bytes())?;
    channel.write_all(&request)?;
    Ok(channel)
}

fn review(
    context: &Context,
    summary: &Summary,
    selection: &CopySelection,
    plan: &Plan,
    confirmed: bool,
) -> control::Result<bool> {
    let sources = match selection {
        CopySelection::Upload(sources) => sources
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect(),
        CopySelection::MediaImport { sources, .. } => sources.clone(),
        CopySelection::MediaExport { selected, .. } => selected.clone(),
        CopySelection::Download { selected, .. } => selected.clone(),
    };
    let destination = match selection {
        CopySelection::Download { destination, .. } => oblivion_cli::file_review::Destination::Computer(destination),
        CopySelection::MediaExport { device, .. } => oblivion_cli::file_review::Destination::Usb(device),
        CopySelection::Upload(_) | CopySelection::MediaImport { .. } => oblivion_cli::file_review::Destination::Workspace,
    };
    oblivion_cli::file_review::write(
        &mut std::io::stderr(),
        context,
        summary,
        plan,
        &sources,
        destination,
    )?;
    if confirmed {
        return Ok(true);
    }
    eprint!("Copy these items? [y/N] ");
    std::io::stderr().flush()?;
    use std::io::BufRead;
    let mut answer = String::new();
    std::io::stdin().lock().take(16).read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn console_progress(
    phase: Phase,
    bytes: u64,
    total: u64,
    previous: &mut Option<(Phase, Instant)>,
) -> std::io::Result<()> {
    if phase == Phase::Copying
        && bytes != total
        && previous
            .as_ref()
            .is_some_and(|(last, at)| *last == phase && at.elapsed() < Duration::from_millis(100))
    {
        return Ok(());
    }
    // A closed terminal fails this write. eprint! would panic and skip the
    // removal of staged plaintext; an error stops the export and removes it.
    let mut stderr = std::io::stderr().lock();
    write!(
        stderr,
        "\r{} · {bytes}/{total} bytes",
        if phase == Phase::Copying {
            "Copying"
        } else {
            "Finalizing"
        }
    )?;
    stderr.flush()?;
    *previous = Some((phase, Instant::now()));
    Ok(())
}

fn file_query<T: serde::de::DeserializeOwned>(
    opening: &Opening,
    request: &Request,
) -> control::Result<T> {
    let (mut connection, lease, client) = control::attach_file(opening)?;
    let result = (|| -> control::Result<T> {
        let request = serde_json::to_vec(&request)?;
        connection.write_all(&(request.len() as u32).to_be_bytes())?;
        connection.write_all(&request)?;
        let mut channel = Channel::new(
            File::from(OwnedFd::from(connection)),
            Duration::from_secs(60),
        )?;
        Ok(oblivion_transfer::endpoint::read_message(
            &mut channel,
            8192,
        )?)
    })();
    let released = control::release_agent(&client, &opening.safe_id);
    drop(lease);
    released?;
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn multiple_inputs_require_an_explicit_collection_name() {
        let selection = super::CopySelection::Upload(vec!["/a/notes".into(), "/b/notes".into()]);
        assert!(selection.name(None).is_err());
        assert_eq!(selection.name(Some("research")).unwrap(), "research");
        let selection = super::CopySelection::Download {
            selected: vec!["workspace/project".into(), "imports/note".into()],
            destination: "/tmp".into(),
        };
        assert!(selection.name(None).is_err());
        assert_eq!(selection.name(Some("research")).unwrap(), "research");
        let single = super::CopySelection::Upload(vec!["/a/notes".into()]);
        assert_eq!(single.name(None).unwrap(), "notes");
        assert_eq!(single.name(Some("renamed")).unwrap(), "renamed");
        assert_eq!(single.name(Some("cafe\u{301}")).unwrap(), "cafe\u{301}");
        let unsafe_name = super::CopySelection::Upload(vec!["/a/note\\draft".into()]);
        assert!(unsafe_name.name(None).is_err());
        assert_eq!(unsafe_name.name(Some("note_draft")).unwrap(), "note_draft");
    }

    #[test]
    fn a_stop_signal_wakes_the_export_and_the_earlier_handler_comes_back() {
        use std::os::fd::AsRawFd;
        let _turn = super::SIGNAL_TESTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let stop = super::StopSignals::install().unwrap();
        let watch = stop.watch().unwrap();
        let mut ready = libc::pollfd { fd: watch.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        assert_eq!(unsafe { libc::poll(&mut ready, 1, 0) }, 0);
        // SIGHUP is what closing the terminal sends. A logout or a signal to
        // a script's process group adds another at the same instant: the
        // export must stay alive to remove its staged plaintext.
        assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        assert_eq!(unsafe { libc::poll(&mut ready, 1, 1000) }, 1);
        assert!(stop.restore());
        let current = unsafe { libc::signal(libc::SIGHUP, libc::SIG_DFL) };
        assert_eq!(current, libc::SIG_DFL);
        let quiet = super::StopSignals::install().unwrap();
        assert!(!quiet.restore());
    }

    #[test]
    fn a_stopped_export_closes_its_attachment_without_waiting_for_a_release() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        let client = "c".repeat(32);
        let (lease, mut controller) = UnixStream::pair().unwrap();
        let mut asked = false;
        super::end_attachment(Some((lease, client.clone())), true, |_| {
            asked = true;
            Ok(())
        })
        .unwrap();
        assert!(!asked);
        // The controller sees the attachment close and releases it by itself.
        assert_eq!(controller.read(&mut [0]).unwrap(), 0);

        // A finished copy keeps its attachment until the release is confirmed.
        let (lease, mut controller) = UnixStream::pair().unwrap();
        controller.set_nonblocking(true).unwrap();
        super::end_attachment(Some((lease, client.clone())), false, |released| {
            assert_eq!(released, client);
            assert_eq!(
                controller.read(&mut [0]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(controller.read(&mut [0]).unwrap(), 0);
        let (lease, _controller) = UnixStream::pair().unwrap();
        assert!(
            super::end_attachment(Some((lease, client)), false, |_| Err("timed out".into()))
                .is_err()
        );
        assert!(super::end_attachment(None, false, |_| unreachable!()).is_ok());
    }

    #[test]
    fn an_export_into_a_folder_that_refuses_writes_gives_the_cause_and_one_outcome() {
        let folder = std::env::temp_dir().join(format!("ob-not-writable-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let operation = "a".repeat(32);
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::ReadOnlyFilesystem,
        ] {
            let error = std::io::Error::from(kind);
            let text = super::not_writable(&error, &folder, "project", &operation).unwrap();
            assert_eq!(
                text,
                format!(
                    "Oblivion cannot write to {}: this computer does not allow it. Nothing was exported. Oblivion removed the unfinished files. Choose a folder you can write to, such as Downloads. (destination_not_writable)",
                    folder.display()
                )
            );
        }
        let other = std::io::Error::from(std::io::ErrorKind::BrokenPipe);
        assert!(super::not_writable(&other, &folder, "project", &operation).is_none());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn export_messages_say_what_was_removed_and_what_is_left() {
        let folder = std::env::temp_dir().join(format!("oblivion-export-outcome-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let operation = "0123456789abcdef0123456789abcdef";
        let outcome = || super::export_outcome(&folder, "project", operation);
        assert_eq!(
            outcome(),
            "Nothing was exported. Oblivion removed the unfinished files."
        );
        // Staging that could not be removed is named, never called removed.
        let staging = folder
            .join(".oblivion-transfers")
            .join(operation)
            .join("pending");
        std::fs::create_dir_all(&staging).unwrap();
        let inbox = folder.join(".oblivion-transfers");
        assert_eq!(
            outcome(),
            format!(
                "Nothing was exported, but Oblivion could not remove the unfinished files in {}. Delete that folder, or export to the same folder again, which removes them.",
                inbox.display()
            )
        );
        std::fs::remove_dir_all(&inbox).unwrap();
        std::fs::create_dir_all(inbox.join("operations").join(operation)).unwrap();
        assert!(outcome().starts_with("Nothing was exported, but Oblivion could not remove"));
        // Another operation's records are not this export's.
        std::fs::remove_dir_all(&inbox).unwrap();
        std::fs::create_dir_all(inbox.join("operations").join("f".repeat(32))).unwrap();
        assert_eq!(
            outcome(),
            "Nothing was exported. Oblivion removed the unfinished files."
        );
        std::fs::remove_dir_all(&inbox).unwrap();
        let copy = folder.join("project");
        std::fs::write(&copy, b"").unwrap();
        assert!(outcome().starts_with(&format!("{} exists. Check it", copy.display())));
        assert!(super::leftovers_removed(1, &folder).contains("an earlier export left in"));
        assert!(super::leftovers_removed(3, &folder).contains("3 earlier exports left in"));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn the_status_hint_names_the_export_folder() {
        let export = super::CopySelection::Download {
            selected: vec!["workspace/project".into()],
            destination: "/Users/me/My Exports".into(),
        };
        assert_eq!(
            super::status_destination(&export),
            " --destination \"/Users/me/My Exports\""
        );
        let import = super::CopySelection::Upload(vec!["/a/notes".into()]);
        assert_eq!(super::status_destination(&import), "");
    }
}
