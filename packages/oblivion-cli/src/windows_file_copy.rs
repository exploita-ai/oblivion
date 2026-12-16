//! Windows Files orchestration. The filesystem authorities, transfer protocol
//! and consent flow are shared with the existing native Files implementation.
use crate::controller::Result;
use crate::file_copy::{CopyCommand, CopyInput, export_outcome};
use crate::windows::{FileAttachment, Runtime};
use crate::windows_ctrl::CtrlStop;
use crate::windows_file_events::Control;
use crate::{file_review, files, run};
use oblivion_transfer::copy_protocol;
use oblivion_transfer::native_file_events::{Identity, Outcome, Phase, Summary};
use oblivion_transfer::native_files::{Context, Direction, Request};
use oblivion_transfer::selection::Plan;
use oblivion_transfer::stream::{PreparedDownload, Received};
use oblivion_transfer::windows_source::SourceSelection;
use oblivion_transfer::{Limits, Receipt};
use oblivion_wire::idle::Opening;
use oblivion_wire::slot::Slot;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub fn run(runtime: &mut Runtime, command: CopyCommand) -> Result<i32> {
    if !command.events_output && !command.confirmed && !std::io::stdin().is_terminal() {
        return Err("A file copy needs review in a terminal, --yes for an explicit unattended copy, or --events for the manager".into());
    }
    // Said before an operation exists, so no record is left to inspect.
    let typed = match &command.selection {
        CopyInput::Upload(paths) => paths.iter().collect::<Vec<_>>(),
        CopyInput::Download { destination, .. } => vec![destination],
        _ => vec![],
    };
    if typed
        .iter()
        .any(|path| crate::file_copy::windows_network_path(path))
    {
        return Err(crate::file_copy::NETWORK_PATH.into());
    }
    // Lexical resolution does not follow a reparse point or contact a network
    // share. The Windows endpoint admits only local, handle-pinned drive paths.
    let selection = match command.selection {
        CopyInput::MediaImport { .. } | CopyInput::MediaExport { .. } => return Err(crate::command::USB_LIVE_ONLY.into()),
        CopyInput::Upload(paths) => Selection::Upload(
            paths
                .iter()
                .map(std::path::absolute)
                .collect::<io::Result<Vec<_>>>()?,
        ),
        CopyInput::Download {
            selected,
            destination,
        } => Selection::Download {
            selected,
            destination: std::path::absolute(destination)?,
        },
    };
    if let Selection::Upload(paths) = &selection
        && let Some(reason) = crate::file_copy::unreadable_windows_source(paths)
    {
        return Err(reason.into());
    }
    if let Selection::Download { destination, .. } = &selection
        && let Some(reason) = crate::file_copy::missing_destination(destination)
    {
        return Err(reason.into());
    }
    let name = selection.name(command.name.as_deref())?;
    let target = files::target(runtime, &command.safe)?;
    let opening = files::opening(runtime, &target, command.expected_opening.as_deref())?;
    let id = match command.operation_id {
        // A Safe refuses a used ID only after the review and the copy began.
        Some(id) if matches!(selection, Selection::Upload(_)) => {
            files::require_new_operation(runtime, &opening, &id)?;
            id
        }
        Some(id) => id,
        None => {
            let mut bytes = [0; 16];
            getrandom::getrandom(&mut bytes).map_err(|_| "file_operation_random_failed")?;
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }
    };
    let context = Context {
        id,
        safe_id: target.safe_id().into(),
        opening: opening.nonce.clone(),
        direction: match selection {
            Selection::Upload(_) => Direction::Import,
            Selection::Download { .. } => Direction::Export,
        },
        name,
    };
    context.validate()?;
    eprintln!(
        "File operation {}. Inspect with oblivion files status --safe {} --operation {}{}",
        context.id,
        context.safe_id,
        context.id,
        status_destination(&selection)
    );
    copy(
        runtime,
        &opening,
        &context,
        &selection,
        &command.safe,
        command.events_output,
        command.confirmed,
        command.json,
    )
}

/// The folder an export's status is read from, as the hint shows it.
fn status_destination(selection: &Selection) -> String {
    match selection {
        Selection::Download { destination, .. } => format!(
            " --destination {}",
            file_review::shown(&destination.to_string_lossy())
        ),
        Selection::Upload(_) => String::new(),
    }
}

enum Selection {
    Upload(Vec<PathBuf>),
    Download {
        selected: Vec<String>,
        destination: PathBuf,
    },
}

impl Selection {
    fn name(&self, requested: Option<&str>) -> Result<String> {
        let first = match self {
            Self::Upload(paths) if paths.len() == 1 => {
                paths[0].file_name().and_then(|name| name.to_str())
            }
            Self::Download { selected, .. } if selected.len() == 1 => {
                selected[0].rsplit('/').next()
            }
            _ => None,
        };
        let name = requested
            .or(first)
            .ok_or("Choose a collection name with --name when selecting multiple paths")?;
        oblivion_transfer::native_files::validate_name(name)
            .map_err(|_| "Choose a valid destination name with --name")?;
        Ok(name.into())
    }
}

enum Copied {
    Complete(Receipt),
    /// An export keeps its records until the command can report it complete.
    Exported(Received),
    Cancelled,
    /// Ctrl-C stopped the copy after approval.
    Stopped,
}

fn copy(
    runtime: &mut Runtime,
    opening: &Opening<Slot>,
    context: &Context,
    selection: &Selection,
    safe: &str,
    events_output: bool,
    confirmed: bool,
    json: bool,
) -> Result<i32> {
    let mut events = events_output
        .then(|| {
            Control::stdio(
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
    // This owner outlives preparation and its borrowed download stream. Even
    // cancelled I/O retains the quiet lease until explicit controller release.
    let mut attachment = None;
    // The manager's cancellation, or else the flag Ctrl-C raises while copying.
    let stop = cancellation(&events);
    let result = match selection {
        Selection::Upload(paths) => import(
            runtime,
            opening,
            context,
            selection,
            paths,
            &mut events,
            confirmed,
            &mut attachment,
            &stop,
        ),
        Selection::Download {
            selected,
            destination,
        } => (|| -> Result<Copied> {
            attachment = Some(runtime.attach_file_export(opening, Arc::clone(&stop))?);
            let prepared = PreparedDownload::prepare(
                attachment
                    .as_mut()
                    .ok_or("file_attachment_missing")?
                    .stream(),
                selected,
                destination,
                context.clone(),
            )?;
            let summary = prepared.summary()?;
            if !approve(
                runtime,
                &mut events,
                context,
                &summary,
                prepared.plan(),
                selection,
                confirmed,
            )? {
                return Ok(Copied::Cancelled);
            }
            for line in
                crate::file_copy::leftovers_removed(prepared.remove_leftovers()?, destination)
            {
                eprintln!("{line}");
            }
            let mut previous = None;
            // Ctrl-C ends the copy at its next read; receive removes its staging.
            let ctrl = events.is_none().then(|| CtrlStop::install(&stop));
            let received = prepared.receive(&summary.manifest_sha256, &mut |phase, bytes| {
                progress(&mut events, &summary, &mut previous, phase, bytes)
            });
            drop(ctrl);
            match received {
                Err(_) if ctrl_stopped(&events, &stop) => Ok(Copied::Stopped),
                received => Ok(Copied::Exported(received?)),
            }
        })(),
    };
    let released = attachment
        .as_mut()
        .map_or(Ok(()), |attachment| runtime.release_file(attachment));
    if let Some(events) = &mut events {
        let outcome = if released.is_ok() {
            match &result {
                Ok(Copied::Complete(_) | Copied::Exported(_)) if events.check().is_ok() => Outcome::Completed,
                Ok(Copied::Cancelled) => Outcome::CancelledBeforeCopy,
                Err(_) if events.cancelled_before_copy() => Outcome::CancelledBeforeCopy,
                _ => Outcome::Interrupted,
            }
        } else {
            Outcome::Interrupted
        };
        // Events stay path-free. The manager reads the reason from stderr, as
        // on Unix (W-223: a refused folder showed only "Preparation stopped").
        if outcome == Outcome::Interrupted
            && let Err(error) = &result
        {
            let reason = match selection {
                Selection::Upload(_) => crate::file_copy::import_does_not_fit(
                    error.as_ref(),
                    safe,
                    || files::ram_only(runtime, opening),
                ),
                Selection::Download { destination, .. }
                    if files::cut_by_stop(&error.to_string()) =>
                {
                    Some(crate::file_copy::export_stopped(
                        destination,
                        &context.name,
                        &context.id,
                    ))
                }
                _ => None,
            }
            .or_else(|| crate::file_copy::refusal(&error.to_string()));
            if let Some(reason) = reason {
                eprintln!("Oblivion: {reason}");
            }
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
    if let (Err(cleanup), Err(_), Selection::Upload(_)) = (&released, &result, &selection)
        && let Some(cut) = files::import_cut_by_lock(&cleanup.to_string(), &context.safe_id, &context.id)
    {
        return Err(cut.into());
    }
    // A refused release keeps an export's records, so its status shows the copy.
    released.map_err(|error| format!("File operation {} cleanup could not be confirmed ({error}). Inspect its status before retrying.", context.id))?;
    let recovery = if matches!(selection, Selection::Download { .. }) {
        "Oblivion removed its unfinished files. Check the destination before you copy again."
    } else {
        "Inspect its status; do not recopy automatically."
    };
    match result.map_err(|error| {
        if let Selection::Upload(_) = selection
            && let Some(text) = crate::file_copy::import_does_not_fit(error.as_ref(), safe, || {
                files::ram_only(runtime, opening)
            })
        {
            return text;
        }
        let error = error.to_string();
        if let Selection::Download { destination, .. } = selection
            && files::cut_by_stop(&error)
        {
            return crate::file_copy::export_stopped(destination, &context.name, &context.id);
        }
        crate::file_copy::refusal(&error).unwrap_or_else(|| {
            format!("File operation {} outcome could not be confirmed ({error}). {recovery}", context.id)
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
            eprintln!("{}", crate::file_copy::CANCELLED);
            Ok(130)
        }
        Copied::Stopped => {
            eprintln!("{}", stopped_text(selection, context));
            Ok(130)
        }
    }
}

/// What Ctrl-C during the copy left, and what to do next.
fn stopped_text(selection: &Selection, context: &Context) -> String {
    match selection {
        Selection::Download { destination, .. } => format!(
            "Export stopped. {}",
            export_outcome(destination, &context.name, &context.id)
        ),
        Selection::Upload(_) => format!(
            "Import stopped. Nothing was published. `oblivion files status --safe {0} --operation {1}` shows what is left in the Safe; remove it with `oblivion files discard --safe {0} --operation {1}`.",
            context.safe_id, context.id
        ),
    }
}

/// Ctrl-C raised the copy's stop flag. With the manager the flag is its own
/// cancellation, which reports through events instead.
fn ctrl_stopped(events: &Option<Control>, stop: &AtomicBool) -> bool {
    events.is_none() && stop.load(Ordering::Acquire)
}

fn import(
    runtime: &mut Runtime,
    opening: &Opening<Slot>,
    context: &Context,
    selection: &Selection,
    paths: &[PathBuf],
    events: &mut Option<Control>,
    confirmed: bool,
    attachment: &mut Option<FileAttachment>,
    stop: &Arc<AtomicBool>,
) -> Result<Copied> {
    let mut source = SourceSelection::prepare(
        paths,
        Limits {
            entries: oblivion_transfer::MAX_ENTRIES,
            bytes: oblivion_transfer::MAX_DOCUMENT_BYTES,
        },
        &mut || events.as_ref().map_or(Ok(()), Control::check),
    )?;
    let summary = Summary::from_manifest(source.manifest(), source.plan())?;
    if !approve(
        runtime,
        events,
        context,
        &summary,
        source.plan(),
        selection,
        confirmed,
    )? {
        return Ok(Copied::Cancelled);
    }
    // A folder that changed during the review is refused before the Safe
    // receives anything, so no record is left to remove.
    source.verify()?;
    // Preparing and declining an import never contacts the guest receiver.
    *attachment = Some(runtime.attach_file(
        opening,
        &Request::Import {
            id: context.id.clone(),
            safe_id: context.safe_id.clone(),
            opening: context.opening.clone(),
            name: context.name.clone(),
        },
        Arc::clone(stop),
    )?);
    let mut previous = None;
    // Ctrl-C ends the copy at its next write instead of the process.
    let ctrl = events.is_none().then(|| CtrlStop::install(stop));
    let sent = copy_protocol::send(
        attachment
            .as_mut()
            .ok_or("file_attachment_missing")?
            .stream(),
        &mut source,
        &context.id,
        &summary.manifest_sha256,
        &mut |phase, bytes| progress(events, &summary, &mut previous, phase, bytes),
    );
    drop(ctrl);
    match sent {
        Err(_) if ctrl_stopped(events, stop) => Ok(Copied::Stopped),
        sent => Ok(Copied::Complete(sent?)),
    }
}

fn cancellation(events: &Option<Control>) -> Arc<AtomicBool> {
    events
        .as_ref()
        .map_or_else(|| Arc::new(AtomicBool::new(false)), Control::cancellation)
}

fn approve(
    runtime: &mut Runtime,
    events: &mut Option<Control>,
    context: &Context,
    summary: &Summary,
    plan: &Plan,
    selection: &Selection,
    confirmed: bool,
) -> Result<bool> {
    if let Some(events) = events {
        events.plan(plan)?;
        events.review(summary.clone())?;
        return Ok(events.wait_approval()?);
    }
    let sources = match selection {
        Selection::Upload(paths) => paths
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect(),
        Selection::Download { selected, .. } => selected.clone(),
    };
    let destination = match selection {
        Selection::Upload(_) => file_review::Destination::Workspace,
        Selection::Download { destination, .. } => file_review::Destination::Computer(destination),
    };
    file_review::write(
        &mut std::io::stderr(),
        context,
        summary,
        plan,
        &sources,
        destination,
    )?;
    if matches!(selection, Selection::Upload(_)) {
        eprintln!("{}", crate::file_copy::WINDOWS_STREAMS);
    }
    if confirmed {
        return Ok(true);
    }
    run::Runtime::confirm(runtime, "copy")
}

fn progress(
    events: &mut Option<Control>,
    summary: &Summary,
    previous: &mut Option<(Phase, Instant)>,
    phase: Phase,
    bytes: u64,
) -> io::Result<()> {
    if let Some(events) = events {
        return events.progress(phase, bytes);
    }
    if phase == Phase::Copying
        && bytes != summary.bytes
        && previous
            .as_ref()
            .is_some_and(|(last, at)| *last == phase && at.elapsed() < Duration::from_millis(100))
    {
        return Ok(());
    }
    eprint!(
        "\r{} · {bytes}/{} bytes",
        if phase == Phase::Copying {
            "Copying"
        } else {
            "Finalizing"
        },
        summary.bytes
    );
    std::io::stderr().flush()?;
    *previous = Some((phase, Instant::now()));
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_status_hint_names_the_export_folder() {
        let export = super::Selection::Download {
            selected: vec!["workspace/project".into()],
            destination: r"C:\Users\me\My Exports".into(),
        };
        assert_eq!(
            super::status_destination(&export),
            r#" --destination "C:\Users\me\My Exports""#
        );
        let import = super::Selection::Upload(vec![r"C:\notes".into()]);
        assert_eq!(super::status_destination(&import), "");
    }
}
