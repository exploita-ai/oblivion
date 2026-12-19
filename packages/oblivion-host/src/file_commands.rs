use oblivion_cli::controller::{Call, Controller};
use oblivion_wire::control::Operation;
use oblivion_cli::file_copy::{CopyCommand, CopyInput, export_outcome};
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
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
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
            if let Some(refusal) =
                oblivion_cli::file_copy::unix_typed_path_refusal(destination, false)
            {
                return Err(refusal.into());
            }
            let destination = Path::new(destination).canonicalize()?;
            return stream::operations::inventory(
                &destination.join(".oblivion-transfers"),
                &destination,
                query,
            )
            .map_err(files::destination_error);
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
            if let Some(refusal) =
                oblivion_cli::file_copy::unix_typed_path_refusal(destination, false)
            {
                return Err(refusal.into());
            }
            let destination = Path::new(destination).canonicalize()?;
            return stream::operations::manage(
                &destination.join(".oblivion-transfers"),
                &destination,
                operation,
                &opening.safe_id,
                &opening.nonce,
                Direction::Export,
                action,
            )
            .map_err(files::destination_error);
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
        replace,
        json,
    } = command;
    let exporting = matches!(&selection, CopyInput::Download { .. } | CopyInput::MediaExport { .. });
    let selection = match selection {
        CopyInput::MediaImport { device, sources } => CopySelection::MediaImport { device, sources },
        CopyInput::MediaExport { device, selected } => CopySelection::MediaExport { device, selected },
        CopyInput::Upload(sources) => CopySelection::Upload(local_sources(&sources)?),
        CopyInput::Download {
            selected,
            destination,
        } => {
            // Said before an operation exists, so no record is left to inspect.
            if let Some(refusal) =
                oblivion_cli::file_copy::unix_typed_path_refusal(&destination, true).or_else(|| {
                    oblivion_cli::file_copy::missing_destination(Path::new(&destination))
                })
            {
                return Err(refusal.into());
            }
            CopySelection::Download {
                selected,
                destination: Path::new(&destination).canonicalize()?,
            }
        }
    };
    let mut controller = NativeFiles(control::Client::new());
    let target = files::target(&mut controller, &safe)?;
    let opening = files::opening(&mut controller, &target, expected_opening.as_deref())?;
    let id = target.safe_id().to_owned();
    let operation_id = match operation_id {
        // A Safe refuses a used ID only after the review and the copy began.
        Some(id) if !exporting => {
            files::require_new_operation(&mut controller, &opening, &id)?;
            id
        }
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
        copy(
            opening,
            context,
            selection,
            &safe,
            events_output,
            confirmed,
            replace,
            json,
        )
    })
}

/// The sources of an import, or why it cannot read one, said before an
/// operation exists: a name longer than this system allows, or a name inside
/// a selected folder that the copy would refuse once it began (W-505).
fn local_sources(typed: &[String]) -> control::Result<Vec<PathBuf>> {
    if let Some(refusal) = typed
        .iter()
        .find_map(|path| oblivion_cli::file_copy::unix_typed_path_refusal(path, true))
    {
        return Err(refusal.into());
    }
    let sources = typed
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
    match oblivion_cli::file_copy::refused_inner_name(&sources, false) {
        Some(refusal) => Err(refusal.into()),
        None => Ok(sources),
    }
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
    /// A signal stopped the copy after approval. `finishing`: an import had
    /// sent every byte, so the Safe may have finished it (L-505).
    Stopped {
        finishing: bool,
    },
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

/// L-505: the stop signals of a copy at a terminal, held from its start until
/// its outcome is printed, and put back on every way out of the command. A
/// signal then stops the copy, or cancels it before approval, instead of
/// ending the process with no word about the record it left.
struct HeldSignals(Option<StopSignals>);

impl HeldSignals {
    fn held(&self) -> bool {
        self.0.is_some()
    }

    fn requested(&self) -> bool {
        self.0.as_ref().is_some_and(StopSignals::requested)
    }

    fn watch(&self) -> std::io::Result<Option<OwnedFd>> {
        self.0.as_ref().map(StopSignals::watch).transpose()
    }
}

impl Drop for HeldSignals {
    fn drop(&mut self) {
        if let Some(signals) = self.0.take() {
            signals.restore();
        }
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

fn copy(
    opening: Opening,
    context: Context,
    selection: CopySelection,
    safe: &str,
    events_output: bool,
    confirmed: bool,
    replace: bool,
    json: bool,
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
    // A copy that a signal or a stop cut leaves its stream unread.
    let mut unfinished = false;
    // L-505: at a terminal, SIGINT, SIGTERM and SIGHUP raise this from here
    // until the outcome is printed. The manager's copies and USB copies keep
    // their own handling.
    let signals = HeldSignals(
        (events.is_none()
            && matches!(
                &selection,
                CopySelection::Upload(_) | CopySelection::Download { .. }
            ))
        .then(StopSignals::install)
        .transpose()?,
    );
    // Set once the copy is confirmed: the Safe or the destination may then
    // hold a record of it.
    let mut started = false;
    // The last progress reported: whether every byte was sent (L-505).
    let reached = std::cell::Cell::new(None);
    let result = (|| -> control::Result<Copied> {
        let prepared = match &selection {
            CopySelection::Upload(sources) => PreparedCopy::Upload(PreparedUpload::prepare(
                sources,
                context.clone(),
                &mut || {
                    // A signal while the selection is read cancels the copy.
                    if signals.requested() {
                        return Err(std::io::Error::other("copy_cancelled"));
                    }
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
                let watch = match &events {
                    Some(events) => Some(events.watch()?),
                    None => signals.watch()?,
                };
                let channel = file_channel(
                    &opening,
                    &json!({"operation":"export"}),
                    watch,
                    &mut attachment,
                )?;
                PreparedCopy::Download(PreparedDownload::prepare_with_replace(
                    channel,
                    selected,
                    destination,
                    context.clone(),
                    replace,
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
        } else if !review(&context, &summary, &selection, prepared.plan(), confirmed, &signals)?
            // A signal during the review: nothing was copied yet (L-505).
            || signals.requested()
        {
            return Ok(Copied::Cancelled);
        }
        started = true;
        let watch = match &events {
            Some(events) => Some(events.watch()?),
            None => signals.watch()?,
        };
        if let Some(events) = &events {
            events.check()?;
        }
        let mut last_progress = None;
        let mut observer = |phase, bytes| {
            reached.set(Some((phase, bytes)));
            if let Some(events) = &mut events {
                return events.progress(phase, bytes);
            }
            console_progress(phase, bytes, summary.bytes, &mut last_progress)
        };
        let import = |watch, attachment: &mut Option<(UnixStream, String)>| {
            // Only a reviewed manifest can acquire the import destination.
            let request = Request::Import {
                id: context.id.clone(),
                safe_id: context.safe_id.clone(),
                opening: context.opening.clone(),
                name: context.name.clone(),
                replace,
            };
            file_channel(&opening, &request, watch, attachment)
        };
        let receipt = match prepared {
            PreparedCopy::Upload(mut prepared) => {
                // Keep a second watch handle for one retry after automatic growth.
                let retry_watch = watch.as_ref().map(OwnedFd::try_clone).transpose()?;
                let mut sent = import(watch, &mut attachment).and_then(|mut channel| {
                    Ok(prepared.send(&mut channel, &digest, &mut observer)?)
                });
                let retry = match &sent {
                    Err(error) if !signals.requested() => {
                        growth_needed(error.as_ref(), summary.bytes)
                    }
                    _ => None,
                };
                if let Some((needed, free)) = retry {
                    // Release the failed import attachment before expanding the Safe.
                    if let Some(old) = attachment.take() {
                        let _ = end_attachment(Some(old), false, |client| {
                            control::release_agent(client, &context.safe_id)
                        });
                    }
                    if request_automatic_growth(&opening, &context.safe_id, needed, free).is_ok() {
                        sent = import(retry_watch, &mut attachment).and_then(|mut channel| {
                            Ok(prepared.send(&mut channel, &digest, &mut observer)?)
                        });
                    }
                }
                return match sent {
                    // The signal ended the copy at its next write (L-505).
                    Err(_) if signals.requested() => {
                        unfinished = true;
                        Ok(Copied::Stopped {
                            finishing: oblivion_cli::file_copy::sent_everything(
                                reached.get(),
                                summary.bytes,
                            ),
                        })
                    }
                    sent => Ok(Copied::Complete(sent?)),
                };
            }
            PreparedCopy::MediaImport(prepared) => prepared.send(&mut import(watch, &mut attachment)?, &digest, &mut observer)?,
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
                for line in oblivion_cli::file_copy::leftovers_removed(
                    prepared.remove_leftovers()?,
                    destination,
                ) {
                    eprintln!("{line}");
                }
                // Ctrl-C, a closed terminal or a stop from the manager ends the
                // copy at its next read, and receive removes what it staged.
                // At a terminal the signals held for the whole copy do it.
                let around = (!signals.held()).then(StopSignals::install).transpose()?;
                if let Some(stop) = &around {
                    prepared.watch(stop.watch()?);
                }
                let result = prepared.receive(&digest, &mut observer);
                let stopped = match around {
                    Some(stop) => stop.restore(),
                    None => signals.requested(),
                };
                unfinished = result.is_err();
                return match result {
                    Ok(received) => Ok(Copied::Exported(received)),
                    Err(_) if stopped => Ok(Copied::Stopped { finishing: false }),
                    Err(error) => Err(error.into()),
                };
            }
        };
        Ok(Copied::Complete(receipt))
    })();
    // L-505: a signal before the copy was confirmed ends the step it
    // interrupts with an error, but no record exists yet: nothing was copied.
    // An export's offer may be left half read, so its attachment is closed,
    // and Ctrl-C does not wait for a release.
    let result = match result {
        Err(_) | Ok(Copied::Cancelled) if !started && signals.requested() => {
            unfinished = true;
            Ok(Copied::Cancelled)
        }
        result => result,
    };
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
                    .or_else(|| stopped(error.as_ref(), destination, &context))
        {
            eprintln!("Oblivion: {reason}");
        } else if let Some(reason) = result
            .as_ref()
            .err()
            .and_then(|error| does_not_fit(error.as_ref(), &selection, &opening, safe))
            .or_else(|| {
                result
                    .as_ref()
                    .err()
                    .and_then(|error| explained(error.as_ref()))
            })
        {
            eprintln!("Oblivion: {reason}");
        } else if let (Err(_) | Ok(Copied::Stopped { .. }), CopySelection::Download { destination, .. }) = (&result, &selection) {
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
                    .or_else(|| stopped(error.as_ref(), destination, &context))
            }
            _ => None,
        };
        refused
            .or_else(|| does_not_fit(error.as_ref(), &selection, &opening, safe))
            .or_else(|| explained(error.as_ref()))
            .unwrap_or_else(|| {
                let what = if known {
                    "stopped"
                } else {
                    "outcome could not be confirmed"
                };
                format!("File operation {} {what} ({error}). {recovery}", context.id)
            })
    })? {
        Copied::Complete(receipt) => {
            println!("{}", files::completed(&receipt, json)?);
            Ok(0)
        }
        Copied::Exported(received) => {
            println!("{}", files::completed(&received.finish(), json)?);
            Ok(0)
        }
        Copied::Cancelled => {
            eprintln!("{}", oblivion_cli::file_copy::CANCELLED);
            Ok(130)
        }
        // What the signal left, with the exact command for its record (L-505).
        Copied::Stopped { finishing } => {
            let text = match &selection {
                CopySelection::Download { destination, .. } => {
                    oblivion_cli::file_copy::export_interrupted(
                        destination,
                        &context.name,
                        &context.safe_id,
                        &context.id,
                    )
                }
                _ => oblivion_cli::file_copy::import_interrupted(
                    &context.safe_id,
                    &context.id,
                    finishing,
                ),
            };
            eprintln!("{text}");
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

/// The bytes an automatic growth must cover when a receiver refuses an import.
fn growth_needed(
    error: &(dyn std::error::Error + 'static),
    bytes: u64,
) -> Option<(u64, Option<u64>)> {
    use oblivion_transfer::copy_protocol::DestinationFull;
    if let Some(full) = DestinationFull::of(error) {
        return Some((
            full.needed,
            full.free_mib
                .map(|free| u64::from(free) * oblivion_host::volume::MIB),
        ));
    }
    (error.to_string() == "safe_full").then_some((bytes, None))
}

/// Ask the controller to enlarge the open Safe using its cached family key.
fn request_automatic_growth(
    opening: &Opening,
    safe_id: &str,
    needed: u64,
    free: Option<u64>,
) -> control::Result<()> {
    let request = oblivion_host::volume::Request::GrowAuto {
        id: safe_id.to_owned(),
        needed,
        free,
    };
    if let Err(code) = request.validate() {
        return Err(code.into());
    }
    let payload = serde_json::to_vec(&request)?;
    let mut controller = NativeFiles(control::Client::new());
    controller.request(Call {
        operation: Operation::SessionStorage,
        slot: Some(opening.slot),
        session: None,
        expected_session: Some(safe_id),
        secret: &payload,
    })?;
    Ok(())
}

/// An import, from this computer or a USB drive, that does not fit in the Safe.
fn does_not_fit(
    error: &(dyn std::error::Error + 'static),
    selection: &CopySelection,
    opening: &Opening,
    safe: &str,
) -> Option<String> {
    if !matches!(
        selection,
        CopySelection::Upload(_) | CopySelection::MediaImport { .. }
    ) {
        return None;
    }
    oblivion_cli::file_copy::import_does_not_fit(error, safe, || {
        files::ram_only(&mut NativeFiles(control::Client::new()), opening)
    })
}

/// An export cut because Oblivion stopped, was locked or the Safe closed:
/// std::io then names only the closed connection.
fn stopped(
    error: &(dyn std::error::Error + 'static),
    destination: &Path,
    context: &Context,
) -> Option<String> {
    files::cut_by_stop(&error.to_string())
        .then(|| oblivion_cli::file_copy::export_stopped(destination, &context.name, &context.id))
}

fn explained(error: &(dyn std::error::Error + 'static)) -> Option<String> {
    let missing = error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    let reason = if missing { "source_not_found".into() } else { error.to_string() };
    oblivion_cli::file_copy::refusal(&reason)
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
    signals: &HeldSignals,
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
    // The terminal stays in its usual line mode here, so there is nothing to
    // restore before the outcome is printed.
    let stop = signals.watch()?;
    let Some(answer) = answer(std::io::stdin().as_fd(), stop.as_ref().map(AsFd::as_fd))? else {
        return Ok(false);
    };
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// One line typed at the review, or None when a stop signal came first
/// (L-505). The handler lets an interrupted read resume, so a plain read
/// would keep waiting for Enter after Ctrl-C. The whole line is read, so
/// nothing typed is left for the shell.
fn answer(
    input: std::os::fd::BorrowedFd<'_>,
    stop: Option<std::os::fd::BorrowedFd<'_>>,
) -> std::io::Result<Option<String>> {
    let mut line = Vec::new();
    let mut buffer = [0u8; 256];
    while !line.ends_with(b"\n") && line.len() < 4096 {
        let mut ready = [input, stop.unwrap_or(input)].map(|fd| libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        let watched = if stop.is_some() { 2 } else { 1 };
        if unsafe { libc::poll(ready.as_mut_ptr(), watched, -1) } < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if stop.is_some() && ready[1].revents != 0 {
            return Ok(None);
        }
        let count =
            unsafe { libc::read(input.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        if count < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if count == 0 {
            break;
        }
        line.extend_from_slice(&buffer[..count as usize]);
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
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
    use std::io::{Read, Write};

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
    fn an_export_cut_by_a_stop_says_so_and_not_the_raw_connection_error() {
        let folder = std::env::temp_dir().join(format!("ob-export-stopped-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let context = oblivion_transfer::native_files::Context {
            id: "a".repeat(32),
            safe_id: "b".repeat(32),
            opening: "c".repeat(32),
            direction: oblivion_transfer::native_files::Direction::Export,
            name: "e134".into(),
        };
        // std::io's text when Oblivion stops during the copy.
        let error = std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "failed to fill whole buffer",
        );
        assert_eq!(
            super::stopped(&error, &folder, &context).unwrap(),
            "Oblivion stopped, was locked, or the Safe was closed before the export finished. Nothing was exported. Oblivion removed the unfinished files."
        );
        let other = std::io::Error::other("source_not_completed");
        assert!(super::stopped(&other, &folder, &context).is_none());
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

    /// W-505: an import from Mac or Linux names a name the copy would refuse
    /// inside a selected folder, or a name longer than this system allows,
    /// before anything is offered or copied.
    #[test]
    fn an_import_names_a_bad_name_before_the_copy() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ob-w505-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let photos = root.join("photos");
        std::fs::create_dir_all(&photos).unwrap();
        std::fs::write(photos.join("ok.txt"), b"x").unwrap();
        let typed = vec![photos.to_str().unwrap().to_owned()];
        assert_eq!(super::local_sources(&typed).unwrap(), [photos.clone()]);
        std::fs::write(photos.join("report\u{202e}fdp.exe"), b"x").unwrap();
        assert_eq!(
            super::local_sources(&typed).unwrap_err().to_string(),
            r#""photos/report\u{202e}fdp.exe" has an invisible character that changes how text is shown. Rename it, then copy again. Nothing was copied. (invalid_path)"#
        );
        let long = vec![format!("{}/{}", root.display(), "é".repeat(128))];
        assert_eq!(
            super::local_sources(&long).unwrap_err().to_string(),
            format!(
                "The name \"{}…\" is longer than this system allows (255 bytes, where a letter such as é or 中 counts 2 or 3). Choose another name. Nothing was copied. (invalid_path)",
                "é".repeat(32)
            )
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_review_answer_is_a_whole_line_and_a_stop_signal_ends_the_wait() {
        use std::os::fd::AsFd;
        let (input, mut typed) = std::os::unix::net::UnixStream::pair().unwrap();
        typed.write_all(b"YES\n").unwrap();
        assert_eq!(
            super::answer(input.as_fd(), None).unwrap().as_deref(),
            Some("YES\n")
        );
        drop(typed);
        assert_eq!(
            super::answer(input.as_fd(), None).unwrap().as_deref(),
            Some("")
        );

        // L-505: Ctrl-C at the review. The handler lets the read resume, so
        // only the stop descriptor can end the wait; nothing was typed.
        let _turn = super::SIGNAL_TESTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (input, _typed) = std::os::unix::net::UnixStream::pair().unwrap();
        let signals = super::HeldSignals(Some(super::StopSignals::install().unwrap()));
        let stop = signals.watch().unwrap().unwrap();
        let raised = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        });
        assert_eq!(
            super::answer(input.as_fd(), Some(stop.as_fd())).unwrap(),
            None
        );
        raised.join().unwrap();
        assert!(signals.requested());
        drop(signals);
        let current = unsafe { libc::signal(libc::SIGINT, libc::SIG_DFL) };
        assert_eq!(current, libc::SIG_DFL);
    }

    const SAFE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const NONCE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const CLIENT: &str = "cccccccccccccccccccccccccccccccc";
    const OPERATION: &str = "dddddddddddddddddddddddddddddddd";

    /// The child process of the test below: a copy at a terminal, through the
    /// real attachment code, to the controller that the parent fakes at
    /// OBLIVION_CONTROL_SOCKET. With OB_COPY_ASK it waits at the prompt. It
    /// prints the exit code.
    #[test]
    #[ignore = "run by a_signal_during_a_terminal_copy_names_what_its_record_holds"]
    fn terminal_copy_fixture() {
        use oblivion_transfer::native_files::{Context, Direction};
        let path = |name| std::path::PathBuf::from(std::env::var_os(name).unwrap());
        let (selection, direction, name) = match std::env::var_os("OB_COPY_DESTINATION") {
            Some(_) => (
                super::CopySelection::Download {
                    selected: vec!["workspace/notes".into()],
                    destination: path("OB_COPY_DESTINATION"),
                },
                Direction::Export,
                "notes",
            ),
            None => (
                super::CopySelection::Upload(vec![path("OB_COPY_SOURCE")]),
                Direction::Import,
                "notes.txt",
            ),
        };
        let opening = oblivion_host::autolock::Opening {
            slot: oblivion_host::scope::Slot::try_from(4).unwrap(),
            safe_id: SAFE.into(),
            nonce: NONCE.into(),
        };
        let context = Context {
            id: OPERATION.into(),
            safe_id: SAFE.into(),
            opening: NONCE.into(),
            direction,
            name: name.into(),
        };
        let confirmed = std::env::var_os("OB_COPY_ASK").is_none();
        let code = oblivion_host::scope::within(opening.slot, || {
            super::copy(
                opening.clone(),
                context,
                selection,
                "GB",
                false,
                confirmed,
                false,
                false,
            )
        })
        .unwrap();
        println!("exit={code}");
    }

    /// The copy in the child process, as its fake controller sees it.
    struct Terminal {
        pid: libc::pid_t,
        folder: std::path::PathBuf,
        stderr: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl Terminal {
        /// Ctrl-C, as the terminal sends it.
        fn interrupt(&self) {
            assert_eq!(unsafe { libc::kill(self.pid, libc::SIGINT) }, 0);
        }

        /// Wait until the copy asks to confirm.
        fn prompted(&self) {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !self.stderr.lock().unwrap().ends_with(b"[y/N] ") {
                assert!(std::time::Instant::now() < deadline, "no review prompt");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }

    /// What the copy printed, and what it left in the export folder.
    struct Ended {
        stdout: String,
        stderr: String,
        exports: std::path::PathBuf,
        exported: Vec<String>,
    }

    /// Run the fixture against a fake controller, which gets the copy's
    /// connections and sends its signal.
    fn terminal_copy(
        export: bool,
        ask: bool,
        controller: impl FnOnce(&std::os::unix::net::UnixListener, &Terminal),
    ) -> Ended {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut bytes = [0; 8];
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut bytes)
            .unwrap();
        // A short path: a socket address has room for about 100 bytes.
        let folder = std::path::PathBuf::from("/tmp")
            .join(format!("ob-l505-{:016x}", u64::from_be_bytes(bytes)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&folder)
            .unwrap();
        let folder = folder.canonicalize().unwrap();
        let socket = folder.join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(folder.join("notes.txt"), b"hello").unwrap();
        std::fs::create_dir_all(folder.join("safe/workspace")).unwrap();
        std::fs::write(folder.join("safe/workspace/notes"), b"hello").unwrap();
        let exports = folder.join("exports");
        std::fs::create_dir(&exports).unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                "file_commands::tests::terminal_copy_fixture",
                "--nocapture",
            ])
            .env("OBLIVION_CONTROL_SOCKET", &socket)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if export {
            command.env("OB_COPY_DESTINATION", &exports);
        } else {
            command.env("OB_COPY_SOURCE", folder.join("notes.txt"));
        }
        if ask {
            command.env("OB_COPY_ASK", "1");
        }
        let mut child = command.spawn().unwrap();
        // Nothing is typed and the input stays open: only a signal can end
        // the prompt.
        let _input = child.stdin.take();
        let stderr = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let reader = {
            let stderr = stderr.clone();
            let mut pipe = child.stderr.take().unwrap();
            std::thread::spawn(move || {
                let mut chunk = [0; 4096];
                loop {
                    match pipe.read(&mut chunk).unwrap() {
                        0 => break,
                        count => stderr.lock().unwrap().extend_from_slice(&chunk[..count]),
                    }
                }
            })
        };
        let terminal = Terminal {
            pid: child.id() as libc::pid_t,
            folder: folder.clone(),
            stderr,
        };
        controller(&listener, &terminal);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                panic!("the copy did not end after its signal");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut stdout = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        reader.join().unwrap();
        // A copy cut by its signal closes its attachment and asks for no
        // release; a finished one asked inside `controller`.
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let mut exported: Vec<_> = std::fs::read_dir(&exports)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        exported.sort();
        if exported.contains(&"notes".to_string()) {
            assert_eq!(std::fs::read(exports.join("notes")).unwrap(), b"hello");
        }
        std::fs::remove_dir_all(&folder).unwrap();
        let stderr = String::from_utf8(terminal.stderr.lock().unwrap().clone()).unwrap();
        Ended {
            stdout,
            stderr,
            exports,
            exported,
        }
    }

    fn accept(listener: &std::os::unix::net::UnixListener) -> std::os::unix::net::UnixStream {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        stream
    }

    /// The copy's file attachment, admitted.
    fn attach(listener: &std::os::unix::net::UnixListener) -> std::os::unix::net::UnixStream {
        let mut attachment = accept(listener);
        assert_eq!(request(&mut attachment)["operation"], "file-attach");
        respond(&mut attachment, CLIENT);
        attachment
    }

    /// One length-prefixed message, as it was sent.
    fn frame(stream: &mut std::os::unix::net::UnixStream) -> Vec<u8> {
        let mut length = [0; 4];
        stream.read_exact(&mut length).unwrap();
        let mut bytes = length.to_vec();
        bytes.resize(4 + u32::from_be_bytes(length) as usize, 0);
        stream.read_exact(&mut bytes[4..]).unwrap();
        bytes
    }

    /// One length-prefixed JSON message.
    fn message(stream: &mut std::os::unix::net::UnixStream) -> serde_json::Value {
        serde_json::from_slice(&frame(stream)[4..]).unwrap()
    }

    /// A controller request: its header, then its secret.
    fn request(stream: &mut std::os::unix::net::UnixStream) -> serde_json::Value {
        let header = message(stream);
        let mut secret = vec![0; header["secret_len"].as_u64().unwrap() as usize];
        stream.read_exact(&mut secret).unwrap();
        header
    }

    fn respond(stream: &mut std::os::unix::net::UnixStream, output: &str) {
        let response =
            serde_json::to_vec(&serde_json::json!({"ok":true,"output":output,"error":null}))
                .unwrap();
        stream
            .write_all(&(response.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&response).unwrap();
    }

    /// The import request and its offer, as the Safe's receiver reads them.
    fn offer(
        stream: &mut std::os::unix::net::UnixStream,
    ) -> (
        oblivion_transfer::endpoint::ReceiveRequest,
        oblivion_transfer::Manifest,
    ) {
        assert!(message(stream).to_string().contains(OPERATION));
        let offer: oblivion_transfer::endpoint::ReceiveRequest =
            oblivion_transfer::endpoint::read_message(stream, 65536).unwrap();
        let manifest = oblivion_transfer::Manifest::read(stream, offer.limits).unwrap();
        (offer, manifest)
    }

    /// Everything the import sends after "receive": the file and the end mark.
    fn payload(
        stream: &mut std::os::unix::net::UnixStream,
        manifest: &oblivion_transfer::Manifest,
    ) {
        stream.write_all(b"receive\n").unwrap();
        let mut sent = vec![0; manifest.bytes() as usize + 8];
        stream.read_exact(&mut sent).unwrap();
        assert_eq!(&sent, b"helloOBLVEND1");
    }

    fn closed(mut stream: std::os::unix::net::UnixStream) {
        assert_eq!(stream.read(&mut [0; 64]).unwrap(), 0);
    }

    /// The release of a finished copy, with Ctrl-C while it is pending.
    fn release_interrupted(listener: &std::os::unix::net::UnixListener, terminal: &Terminal) {
        let mut release = accept(listener);
        let header = request(&mut release);
        assert_eq!(header["operation"], "agent-release");
        assert_eq!(header["session"], CLIENT);
        terminal.interrupt();
        std::thread::sleep(std::time::Duration::from_millis(200));
        respond(&mut release, "");
    }

    /// A Safe that exports `workspace/notes` through the real source endpoint.
    /// The test relays each step, so it can stop the export between two.
    struct Source {
        relay: std::os::unix::net::UnixStream,
        sender: std::thread::JoinHandle<std::io::Result<()>>,
    }

    impl Source {
        /// Answer the export's request with the offer and its manifest.
        fn offer(terminal: &Terminal, attachment: &mut std::os::unix::net::UnixStream) -> Self {
            assert_eq!(
                message(attachment),
                serde_json::json!({"operation":"export"})
            );
            let (safe, mut relay) = std::os::unix::net::UnixStream::pair().unwrap();
            relay
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let root = terminal.folder.join("safe");
            let sender = std::thread::spawn(move || {
                oblivion_transfer::endpoint::documents(
                    &mut oblivion_transfer::channel::Channel::new(
                        std::fs::File::from(std::os::fd::OwnedFd::from(safe)),
                        std::time::Duration::from_secs(30),
                    )?,
                    &root,
                )
            });
            relay.write_all(&frame(attachment)).unwrap();
            attachment.write_all(&frame(&mut relay)).unwrap();
            let mut manifest = [0; 12];
            relay.read_exact(&mut manifest).unwrap();
            let mut header =
                vec![0; u32::from_be_bytes(manifest[8..].try_into().unwrap()) as usize];
            relay.read_exact(&mut header).unwrap();
            attachment.write_all(&manifest).unwrap();
            attachment.write_all(&header).unwrap();
            Self { relay, sender }
        }

        /// Relay the approval and the file. Returns the receipt the export
        /// sends once its copy is published.
        fn copy(&mut self, attachment: &mut std::os::unix::net::UnixStream) -> Vec<u8> {
            self.relay.write_all(&frame(attachment)).unwrap();
            let mut sent = [0; 13];
            self.relay.read_exact(&mut sent).unwrap();
            assert_eq!(&sent, b"helloOBLVEND1");
            attachment.write_all(&sent).unwrap();
            frame(attachment)
        }

        /// Relay the receipt and the Safe's last word: the export is complete.
        fn confirm(mut self, attachment: &mut std::os::unix::net::UnixStream, receipt: &[u8]) {
            self.relay.write_all(receipt).unwrap();
            let mut copied = [0; 7];
            self.relay.read_exact(&mut copied).unwrap();
            attachment.write_all(&copied).unwrap();
            self.sender.join().unwrap().unwrap();
        }

        /// The export ended before the Safe's last step.
        fn cut(self) {
            drop(self.relay);
            assert!(self.sender.join().unwrap().is_err());
        }
    }

    #[test]
    fn a_signal_during_a_terminal_copy_names_what_its_record_holds() {
        let status = format!("`oblivion files status --safe {SAFE} --operation {OPERATION}`");
        let discard = format!("`oblivion files discard --safe {SAFE} --operation {OPERATION}`");
        let cancelled = "\nCancelled. Nothing was copied.\n";
        let ended = |ended: &Ended, code: i32, text: &str| {
            assert!(
                ended.stdout.contains(&format!("exit={code}\n")),
                "{}",
                ended.stdout
            );
            assert!(ended.stderr.ends_with(text), "{}", ended.stderr);
        };

        // L-505: Ctrl-C at the confirmation of an import.
        let import = terminal_copy(false, true, |_, terminal| {
            terminal.prompted();
            terminal.interrupt();
        });
        ended(&import, 130, &format!("[y/N] {cancelled}"));

        // While copying: not every byte reached the Safe.
        let import = terminal_copy(false, false, |listener, terminal| {
            let mut attachment = attach(listener);
            offer(&mut attachment);
            terminal.interrupt();
            closed(attachment);
        });
        ended(
            &import,
            130,
            &format!(
                "\nImport stopped. Nothing was published. {status} shows what is left in the Safe; remove it with {discard}.\n"
            ),
        );

        // At "Finalizing" every byte was sent: only the record can tell.
        let import = terminal_copy(false, false, |listener, terminal| {
            let mut attachment = attach(listener);
            let (_, manifest) = offer(&mut attachment);
            payload(&mut attachment, &manifest);
            terminal.interrupt();
            closed(attachment);
        });
        ended(
            &import,
            130,
            &format!(
                "\nImport stopped while the Safe was finishing it, so it may be complete. {status} shows whether it is; remove an unfinished copy with {discard}.\n"
            ),
        );

        // After the receipt the copy is complete: a signal during its release
        // must not end the command before it says so.
        let import = terminal_copy(false, false, |listener, terminal| {
            let mut attachment = attach(listener);
            let (offer, manifest) = offer(&mut attachment);
            payload(&mut attachment, &manifest);
            oblivion_transfer::endpoint::write_message(
                &mut attachment,
                &oblivion_transfer::Receipt {
                    id: offer.approval.id,
                    manifest_sha256: manifest.sha256(),
                    entries: manifest.entries().len(),
                    bytes: manifest.bytes(),
                },
            )
            .unwrap();
            release_interrupted(listener, terminal);
            closed(attachment);
        });
        ended(&import, 0, "\n");
        assert!(
            import.stdout.contains("Copied 1 item, 5 bytes.\n"),
            "{}",
            import.stdout
        );
        assert!(!import.stderr.contains("stopped"), "{}", import.stderr);

        // Ctrl-C before an export's offer arrived: nothing was written.
        let export = terminal_copy(true, false, |listener, terminal| {
            let mut attachment = attach(listener);
            assert_eq!(
                message(&mut attachment),
                serde_json::json!({"operation":"export"})
            );
            terminal.interrupt();
            let mut unread = vec![];
            attachment.read_to_end(&mut unread).unwrap();
        });
        ended(&export, 130, cancelled);
        assert!(export.exported.is_empty(), "{:?}", export.exported);

        // At the confirmation of an export.
        let export = terminal_copy(true, true, |listener, terminal| {
            let mut attachment = attach(listener);
            let source = Source::offer(terminal, &mut attachment);
            terminal.prompted();
            terminal.interrupt();
            closed(attachment);
            source.cut();
        });
        ended(&export, 130, &format!("[y/N] {cancelled}"));
        assert!(export.exported.is_empty(), "{:?}", export.exported);

        // While copying: the export removes what it staged.
        let export = terminal_copy(true, false, |listener, terminal| {
            let mut attachment = attach(listener);
            let source = Source::offer(terminal, &mut attachment);
            // Its approval: the copy started.
            frame(&mut attachment);
            terminal.interrupt();
            closed(attachment);
            source.cut();
        });
        ended(
            &export,
            130,
            "\nExport stopped. Nothing was exported. Oblivion removed the unfinished files.\n",
        );
        assert!(export.exported.is_empty(), "{:?}", export.exported);

        // At "Finalizing" the copy is in the folder, but the Safe never
        // confirmed it: its records stay for status.
        let export = terminal_copy(true, false, |listener, terminal| {
            let mut attachment = attach(listener);
            let mut source = Source::offer(terminal, &mut attachment);
            source.copy(&mut attachment);
            terminal.interrupt();
            closed(attachment);
            source.cut();
        });
        let exports = export.exports.display();
        ended(
            &export,
            130,
            &format!(
                "\nExport stopped. {exports}/notes exists. Check it with `oblivion files status --safe {SAFE} --operation {OPERATION} --destination \"{exports}\"` before you use it.\n"
            ),
        );
        assert_eq!(export.exported, [".oblivion-transfers", "notes"]);

        // Confirmed by the Safe: a signal during the release changes nothing.
        let export = terminal_copy(true, false, |listener, terminal| {
            let mut attachment = attach(listener);
            let mut source = Source::offer(terminal, &mut attachment);
            let receipt = source.copy(&mut attachment);
            source.confirm(&mut attachment, &receipt);
            release_interrupted(listener, terminal);
            closed(attachment);
        });
        ended(&export, 0, "\n");
        assert!(
            export.stdout.contains("Copied 1 item, 5 bytes.\n"),
            "{}",
            export.stdout
        );
        assert!(!export.stderr.contains("stopped"), "{}", export.stderr);
        assert_eq!(export.exported, ["notes"]);
    }
}
