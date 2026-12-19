//! Windows Files orchestration. The filesystem authorities, transfer protocol
//! and consent flow are shared with the existing native Files implementation.
use crate::controller::Result;
use crate::file_copy::{CopyCommand, CopyInput};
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
    let selection = match command.selection {
        CopyInput::MediaImport { .. } | CopyInput::MediaExport { .. } => return Err(crate::command::USB_LIVE_ONLY.into()),
        CopyInput::Upload(paths) => Selection::Upload(local_sources(&paths)?),
        CopyInput::Download {
            selected,
            destination,
        } => Selection::Download {
            selected,
            destination: local_path(&destination, true)?,
        },
    };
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
        command.replace,
        command.json,
    )
}

/// The path a copy, or an export's records, use for a typed path, or why
/// Windows or Oblivion cannot use it (W-505), said before anything is offered,
/// copied or read. Lexical resolution does not follow a reparse point or
/// contact a network share. The Windows endpoint admits only local,
/// handle-pinned drive paths.
pub(crate) fn local_path(typed: &str, copy: bool) -> Result<PathBuf> {
    if let Some(refusal) = crate::file_copy::windows_typed_path_refusal(typed, copy) {
        return Err(refusal.into());
    }
    let resolved = std::path::absolute(typed)?;
    let resolved = resolved.to_str().ok_or("invalid_native_path")?;
    Ok(crate::file_copy::windows_resolved_path(resolved, copy)?)
}

/// The sources of an import, or why it cannot read one: a path Windows or
/// Oblivion cannot use, nothing at a path, or a name inside a selected folder
/// that the Windows endpoint would refuse once the copy began (W-505).
fn local_sources(typed: &[String]) -> Result<Vec<PathBuf>> {
    let paths = typed
        .iter()
        .map(|path| local_path(path, true))
        .collect::<Result<Vec<_>>>()?;
    match crate::file_copy::unreadable_windows_source(&paths) {
        Some(reason) => Err(reason.into()),
        None => Ok(paths),
    }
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
    /// Ctrl-C stopped the copy after approval. `finishing`: an import had
    /// sent every byte, so the Safe may have finished it (W-209).
    Stopped {
        finishing: bool,
    },
}

fn copy(
    runtime: &mut Runtime,
    opening: &Opening<Slot>,
    context: &Context,
    selection: &Selection,
    safe: &str,
    events_output: bool,
    confirmed: bool,
    replace: bool,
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
    // The manager's cancellation, or else the flag Ctrl-C raises.
    let stop = cancellation(&events);
    // W-209: at a console, Ctrl-C raises that flag from here until the outcome
    // is printed, instead of ending the process with STATUS_CONTROL_C_EXIT and
    // no text. A handler held only while copying left "Finalizing" and the
    // release after it uncovered, which cut copies that had finished.
    let _ctrl = events.is_none().then(|| CtrlStop::install(&stop));
    // Set once the Safe or the destination may hold a record of this copy.
    let mut started = false;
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
            &mut started,
            replace,
        ),
        Selection::Download {
            selected,
            destination,
        } => (|| -> Result<Copied> {
            attachment = Some(runtime.attach_file_export(opening, Arc::clone(&stop))?);
            let prepared = PreparedDownload::prepare_with_replace(
                attachment
                    .as_mut()
                    .ok_or("file_attachment_missing")?
                    .stream(),
                selected,
                destination,
                context.clone(),
                replace,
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
            // Ctrl-C during the review: nothing was written yet (W-209).
            if ctrl_stopped(&events, &stop) {
                return Ok(Copied::Cancelled);
            }
            started = true;
            for line in
                crate::file_copy::leftovers_removed(prepared.remove_leftovers()?, destination)
            {
                eprintln!("{line}");
            }
            let mut previous = None;
            // Ctrl-C ends the copy at its next read; receive removes its staging.
            let received = prepared.receive(&summary.manifest_sha256, &mut |phase, bytes| {
                progress(&mut events, &summary, &mut previous, phase, bytes)
            });
            match received {
                Err(_) if ctrl_stopped(&events, &stop) => Ok(Copied::Stopped { finishing: false }),
                received => Ok(Copied::Exported(received?)),
            }
        })(),
    };
    // W-209: Ctrl-C before the copy was confirmed ends the step it interrupts
    // with an error, but no record exists yet: nothing was copied.
    let result = match result {
        Err(_) if !started && ctrl_stopped(&events, &stop) => Ok(Copied::Cancelled),
        result => result,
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
        Copied::Stopped { finishing } => {
            eprintln!("{}", stopped_text(selection, context, finishing));
            Ok(130)
        }
    }
}

/// What Ctrl-C during the copy left, and the exact command to run next.
fn stopped_text(selection: &Selection, context: &Context, finishing: bool) -> String {
    match selection {
        Selection::Download { destination, .. } => crate::file_copy::export_interrupted(
            destination,
            &context.name,
            &context.safe_id,
            &context.id,
        ),
        Selection::Upload(_) => {
            crate::file_copy::import_interrupted(&context.safe_id, &context.id, finishing)
        }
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
    started: &mut bool,
    replace: bool,
) -> Result<Copied> {
    let mut source = SourceSelection::prepare(
        paths,
        Limits {
            entries: oblivion_transfer::MAX_ENTRIES,
            bytes: oblivion_transfer::MAX_DOCUMENT_BYTES,
        },
        &mut || {
            // Ctrl-C while the selection is read cancels the copy (W-209).
            if ctrl_stopped(events, stop) {
                return Err(io::Error::other("copy_cancelled"));
            }
            events.as_ref().map_or(Ok(()), Control::check)
        },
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
    // Ctrl-C during the review or the check above: nothing reached the Safe.
    if ctrl_stopped(events, stop) {
        return Ok(Copied::Cancelled);
    }
    *started = true;
    let mut previous = None;
    // The last progress reported: whether every byte was sent (W-209).
    let mut reached = None;
    // Preparing and declining an import never contacts the guest receiver.
    // Ctrl-C ends the copy at its next write instead of the process.
    let sent = runtime
        .attach_file(
            opening,
            &Request::Import {
                id: context.id.clone(),
                safe_id: context.safe_id.clone(),
                opening: context.opening.clone(),
                name: context.name.clone(),
                replace,
            },
            Arc::clone(stop),
        )
        .and_then(|attached| {
            Ok(copy_protocol::send(
                attachment.insert(attached).stream(),
                &mut source,
                &context.id,
                &summary.manifest_sha256,
                &mut |phase, bytes| {
                    reached = Some((phase, bytes));
                    progress(events, &summary, &mut previous, phase, bytes)
                },
            )?)
        });
    match sent {
        Err(_) if ctrl_stopped(events, stop) => Ok(Copied::Stopped {
            finishing: crate::file_copy::sent_everything(reached, summary.bytes),
        }),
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

    /// W-505: the paths of the pass-5 report, resolved by Windows itself.
    #[test]
    fn a_path_windows_cannot_use_is_refused_in_plain_words_before_the_copy() {
        let refused = |path: &str, copy| super::local_path(path, copy).unwrap_err().to_string();
        let folder = std::env::temp_dir()
            .to_str()
            .unwrap()
            .trim_end_matches('\\')
            .to_owned();
        assert_eq!(
            refused(&format!(r"{folder}\out?3"), true),
            r#"The name "out?3" has a character Windows does not allow in names (? * < > | " :). Choose another name. Nothing was copied. (unsupported_windows_name)"#
        );
        assert_eq!(
            refused(&format!(r"{folder}\out*3"), false),
            r#"The name "out*3" has a character Windows does not allow in names (? * < > | " :). No export can be in a folder with this name. Give the folder you exported to. (unsupported_windows_name)"#
        );
        // A quoted path that ends in \" keeps the quote and what follows.
        assert_eq!(
            refused(&format!(r#"{folder}\out3" --yes"#), true),
            r#"The name "out3\" --yes" has a character Windows does not allow in names (? * < > | " :). Choose another name. Nothing was copied. (unsupported_windows_name)"#
        );
        // Resolving alone would name the device \\.\nul.
        assert_eq!(
            refused(&format!(r"{folder}\nul"), true),
            r#""nul" is a name Windows keeps for devices. Choose another name. Nothing was copied. (unsupported_windows_name)"#
        );
        assert_eq!(
            refused(&format!("{folder}\\out\u{202e}3"), true),
            r#"The name "out\u{202e}3" has an invisible character that changes how text is shown. Choose another name. Nothing was copied. (invalid_path)"#
        );
        assert_eq!(
            refused(&format!(r"{folder}\{}", "a".repeat(256)), false),
            format!(
                "The name \"{}…\" is longer than Windows allows (255 characters). No export can be in a folder with this name. Give the folder you exported to. (invalid_path)",
                "a".repeat(32)
            )
        );
        assert_eq!(
            super::local_path(&format!(r"{folder}\{}", "a".repeat(255)), true).unwrap(),
            std::path::PathBuf::from(format!(r"{folder}\{}", "a".repeat(255)))
        );
        assert_eq!(
            refused(r"\\server\share\out3", false),
            crate::file_copy::NETWORK_FOLDER
        );
        assert_eq!(
            refused(r"\\server\share\out3", true),
            crate::file_copy::NETWORK_PATH
        );
        // A trailing backslash names the same folder.
        for typed in [format!(r"{folder}\out3\"), format!(r"{folder}\out3\\")] {
            assert_eq!(
                super::local_path(&typed, true).unwrap(),
                std::path::PathBuf::from(format!(r"{folder}\out3"))
            );
        }
        assert_eq!(
            super::local_path(r"C:\", false).unwrap(),
            std::path::PathBuf::from(r"C:\")
        );
    }

    /// W-505: a name inside a selected folder that the Windows endpoint
    /// refuses is named from the selection before anything is offered.
    #[test]
    fn a_bad_name_inside_a_selected_folder_is_refused_before_the_copy() {
        let root = std::env::temp_dir().join(format!("ob-w505-inner-{}", std::process::id()));
        // Windows creates device names and a dot at the end only verbatim.
        let verbatim =
            |path: &std::path::Path| std::path::PathBuf::from(format!(r"\\?\{}", path.display()));
        let _ = std::fs::remove_dir_all(verbatim(&root));
        let photos = root.join("photos");
        std::fs::create_dir_all(photos.join("sub")).unwrap();
        std::fs::write(photos.join("ok.txt"), b"x").unwrap();
        let typed = |path: &std::path::Path| vec![path.to_str().unwrap().to_owned()];
        assert_eq!(
            super::local_sources(&typed(&photos)).unwrap(),
            [photos.clone()]
        );
        std::fs::write(photos.join("report\u{202e}fdp.exe"), b"x").unwrap();
        assert_eq!(
            super::local_sources(&typed(&photos))
                .unwrap_err()
                .to_string(),
            r#""photos/report\u{202e}fdp.exe" has an invisible character that changes how text is shown. Rename it, then copy again. Nothing was copied. (invalid_path)"#
        );
        std::fs::write(verbatim(&photos.join(r"sub\CON")), b"x").unwrap();
        std::fs::write(verbatim(&photos.join(r"sub\notes.")), b"x").unwrap();
        assert_eq!(
            super::local_sources(&typed(&photos))
                .unwrap_err()
                .to_string(),
            r#""photos/report\u{202e}fdp.exe" has an invisible character that changes how text is shown, and 2 more names cannot be copied either. Rename them, then copy again. Nothing was copied. (invalid_path)"#
        );
        assert_eq!(
            super::local_sources(&typed(&photos.join("sub")))
                .unwrap_err()
                .to_string(),
            r#""sub/CON" has a name Windows keeps for devices, and 1 more name cannot be copied either. Rename them, then copy again. Nothing was copied. (unsupported_windows_name)"#
        );
        let missing = root.join("missing");
        assert!(
            super::local_sources(&typed(&missing))
                .unwrap_err()
                .to_string()
                .ends_with("(source_not_found)")
        );
        std::fs::remove_file(verbatim(&photos.join(r"sub\CON"))).unwrap();
        std::fs::remove_file(verbatim(&photos.join(r"sub\notes."))).unwrap();
        std::fs::remove_dir_all(verbatim(&root)).unwrap();
    }
}
