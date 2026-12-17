//! Shared Files copy syntax. This module performs no filesystem, terminal or
//! controller I/O; native endpoints own path resolution, preparation and copy.
use crate::controller::Result;
use oblivion_transfer::selection;
use oblivion_wire::control::valid_id;

pub fn parse(args: &[String]) -> Result<CopyCommand> {
    let operation = args
        .first()
        .map(String::as_str)
        .ok_or("Choose files import or export")?;
    if !matches!(operation, "import" | "export") {
        return Err("Choose files import or export".into());
    }
    let mut safe = None;
    let mut name = None;
    let mut paths = vec![];
    let mut sources = vec![];
    let mut selected = vec![];
    let mut operation_id = None;
    let mut expected_opening = None;
    let mut destination = None;
    let mut device = None;
    let mut events_output = false;
    let mut confirmed = false;
    let mut json = false;
    let mut options = args.iter().skip(1);
    while let Some(value) = options.next() {
        match value.as_str() {
            "--safe" => {
                if safe.is_some() {
                    return Err("Duplicate --safe".into());
                }
                safe = Some(options.next().ok_or("Missing Safe name")?.clone());
            }
            "--json" => json = true,
            "--events" => events_output = true,
            "--yes" => confirmed = true,
            "--operation" => {
                if operation_id.is_some() {
                    return Err("Duplicate --operation".into());
                }
                operation_id = Some(options.next().ok_or("Missing operation ID")?.clone());
            }
            "--opening" => {
                if expected_opening.is_some() {
                    return Err("Duplicate --opening".into());
                }
                expected_opening = Some(options.next().ok_or("Missing opening nonce")?.clone());
            }
            "--destination" => {
                if destination.is_some() {
                    return Err("Duplicate --destination".into());
                }
                destination = Some(
                    options
                        .next()
                        .ok_or("Missing destination directory")?
                        .clone(),
                );
            }
            "--source" => sources.push(options.next().ok_or("Missing source path")?.clone()),
            "--usb" if device.is_none() => {
                device = Some(options.next().ok_or("Missing USB device ID")?.clone());
            }
            "--path" => selected.push(options.next().ok_or("Missing Safe path")?.clone()),
            "--name" => {
                if name.is_some() {
                    return Err("Duplicate --name".into());
                }
                name = Some(options.next().ok_or("Missing destination name")?.clone());
            }
            "--limit" => return Err("--limit applies only to files transfers".into()),
            "--cursor" => {
                return Err("--cursor applies to directory listing or files transfers".into());
            }
            value if value.starts_with('-') => return Err("Unknown file option".into()),
            _ => paths.push(value),
        }
    }
    if events_output && confirmed {
        return Err(
            "Event copies require their reviewed approval; --yes cannot be combined with --events"
                .into(),
        );
    }
    let usb_export = operation == "export" && device.is_some();
    if operation == "import"
        && (!paths.is_empty()
            || sources.is_empty()
            || !selected.is_empty()
            || destination.is_some())
        || operation == "export"
            && (!paths.is_empty()
                || selected.is_empty()
                || !sources.is_empty()
                || device.is_some() == destination.is_some())
    {
        // USB transfers exist only in Live, whose help lists --usb ID.
        return Err(if operation == "import" {
            "Use files import --safe SAFE --source PATH [--source PATH...]. See oblivion --help."
        } else {
            "Use files export --safe SAFE --path workspace/PATH --destination DIR. See oblivion --help."
        }
        .into());
    }
    if usb_export && (confirmed || name.is_some()) {
        return Err("USB export requires manifest approval and uses its own operation folder. Omit --yes and --name.".into());
    }
    for value in operation_id.iter().chain(expected_opening.iter()) {
        if !valid_id(value) {
            return Err("Invalid operation or opening ID".into());
        }
    }
    let safe = safe.ok_or("Choose a Safe with --safe NAME")?;
    let paths = if operation == "import" {
        &sources
    } else {
        &selected
    };
    if paths.len() > selection::MAX_SELECTIONS {
        return Err("selection_limit".into());
    }
    if paths.iter().map(String::len).sum::<usize>() > selection::MAX_SELECTION_BYTES {
        return Err("selection_byte_limit".into());
    }
    if paths.len() > 1 && name.is_none() && !usb_export {
        return Err("Choose a collection name with --name when selecting multiple paths".into());
    }
    if let Some(name) = &name {
        oblivion_transfer::native_files::validate_name(name)
            .map_err(|_| "Choose a valid destination name with --name")?;
    }
    let selection = if operation == "import" {
        match device {
            Some(device) => {
                validate_device(&device)?;
                for path in &sources {
                    if path.is_empty() {
                        return Err("Choose a relative file or folder on the USB".into());
                    }
                    oblivion_transfer::browser::Request {
                        path: path.clone(),
                        after: None,
                        limit: 1,
                    }
                    .validate()?;
                }
                CopyInput::MediaImport { device, sources }
            }
            None => CopyInput::Upload(sources),
        }
    } else {
        // Shared selections also admit absolute host sources. Safe exports
        // accept only logical paths within their two public roots.
        if selected
            .iter()
            .any(|path| !matches!(path.split('/').next(), Some("workspace" | "imports")))
        {
            return Err("Export paths must be under workspace or imports".into());
        }
        selection::validate_paths(&selected)?;
        match device {
            Some(device) => {
                validate_device(&device)?;
                CopyInput::MediaExport { device, selected }
            }
            None => CopyInput::Download {
                selected,
                destination: destination.ok_or("Missing destination directory")?,
            },
        }
    };
    Ok(CopyCommand {
        safe,
        name,
        selection,
        operation_id,
        expected_opening,
        events_output,
        confirmed,
        json,
    })
}

/// The shared syntax is admitted before runtime startup. Local paths remain
/// literal native strings; filesystem resolution and authorization stay native.
pub struct CopyCommand {
    pub safe: String,
    pub name: Option<String>,
    pub selection: CopyInput,
    pub operation_id: Option<String>,
    pub expected_opening: Option<String>,
    pub events_output: bool,
    pub confirmed: bool,
    /// A finished copy prints its receipt instead of a sentence.
    pub json: bool,
}

impl CopyCommand {
    pub fn needs_live_media(&self) -> bool {
        matches!(&self.selection, CopyInput::MediaImport { .. } | CopyInput::MediaExport { .. })
    }
}

pub struct MediaBrowse {
    pub safe: String,
    pub device: String,
    pub opening: String,
}

impl MediaBrowse {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut safe = None;
        let mut device = None;
        let mut opening = None;
        let mut args = args.iter();
        while let Some(key) = args.next() {
            let target = match key.as_str() {
                "--safe" => &mut safe,
                "--usb" => &mut device,
                "--opening" => &mut opening,
                _ => return Err("Unknown USB browser option".into()),
            };
            if target.is_some() {
                return Err("Duplicate USB browser option".into());
            }
            *target = Some(args.next().ok_or("Missing USB browser value")?.clone());
        }
        let safe = safe.ok_or("Choose a Safe with --safe NAME")?;
        oblivion_wire::session_title::validate(&safe)?;
        let device = device.ok_or("Choose a USB device with --usb ID")?;
        validate_device(&device)?;
        let opening = opening.filter(|value| valid_id(value)).ok_or("Invalid opening ID")?;
        Ok(Self { safe, device, opening })
    }
}

fn validate_device(device: &str) -> Result<()> {
    if !oblivion_wire::live_media::valid_device_id(device) {
        return Err("Invalid USB device ID".into());
    }
    Ok(())
}

pub enum CopyInput {
    Upload(Vec<String>),
    MediaImport { device: String, sources: Vec<String> },
    MediaExport { device: String, selected: Vec<String> },
    Download {
        selected: Vec<String>,
        destination: String,
    },
}

/// A copy declined at its review, or stopped by Ctrl-C there.
pub const CANCELLED: &str = "Cancelled. Nothing was copied.";

/// Said for a path on another computer, and for a Windows device or verbatim
/// path: the native endpoints open only folders on this computer's drives.
pub const NETWORK_PATH: &str = "Oblivion copies only from and to folders on this computer's drives, not network paths. Use a path that starts with a drive letter, such as C:\\Users. Nothing was copied. (local_drive_path_required)";

/// A Windows path that names a network share (\\server\share), a device or
/// a verbatim path (\\?\, \\.\): checked before an operation exists.
pub fn windows_network_path(path: &str) -> bool {
    matches!(path.as_bytes(), [b'\\' | b'/', b'\\' | b'/', ..])
}

/// An export into a folder that is not there, checked before an operation
/// exists, so no record is left to inspect.
pub fn missing_destination(path: &std::path::Path) -> Option<String> {
    let shown = crate::file_review::shown(&path.to_string_lossy());
    match std::fs::metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(format!(
            "There is no folder {shown}. Create it or choose an existing folder. Nothing was copied. (destination_not_found)"
        )),
        Ok(metadata) if !metadata.is_dir() => Some(format!(
            "{shown} is not a folder. Choose the folder to export into. Nothing was copied. (destination_not_folder)"
        )),
        _ => None,
    }
}

/// Why a copy published nothing, for refusals that leave no record: the
/// shared Files texts, and these.
pub fn refusal(error: &str) -> Option<String> {
    match error {
        "selection_changed" => Some(
            "A selected folder changed after the review. Nothing was copied. Run the same command to review it again. (selection_changed)"
                .into(),
        ),
        "local_drive_path_required" => Some(NETWORK_PATH.into()),
        _ => crate::explain::file_copy(error),
    }
}

/// What a person needs to know after an export that did not finish. It looks
/// at the destination itself, so it never claims a removal that failed.
pub fn export_outcome(destination: &std::path::Path, name: &str, operation: &str) -> String {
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

/// An import that does not fit in the Safe: what it needs, what is free when
/// the Safe said so, and how to make room. `ram_only` is asked only then.
pub fn import_does_not_fit(
    error: &(dyn std::error::Error + 'static),
    safe: &str,
    ram_only: impl FnOnce() -> bool,
) -> Option<String> {
    use oblivion_transfer::copy_protocol::DestinationFull;
    let full = DestinationFull::of(error);
    if full.is_none() && error.to_string() != "safe_full" {
        return None;
    }
    let room = |what: &str| {
        if ram_only() {
            format!("Delete files in {what}: a RAM-only Safe cannot grow.")
        } else {
            let name = if !safe.is_empty()
                && safe
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            {
                safe.to_owned()
            } else {
                "SAFE".into()
            };
            format!(
                "Delete files in {what}, or close it and make it larger with oblivion safe grow {name} MIB."
            )
        }
    };
    Some(match full {
        Some(full) => {
            let needed = full.needed.div_ceil(1024 * 1024);
            let start = match full.free_mib {
                Some(free) => {
                    format!("These files need {needed} MiB and the Safe has {free} MiB free.")
                }
                None => format!("These files need {needed} MiB, more than the Safe has free."),
            };
            format!(
                "{start} Nothing was copied. {} (insufficient_destination_space)",
                room("the Safe")
            )
        }
        None => format!(
            "This Safe is full. Nothing was copied. {} (safe_full)",
            room("it")
        ),
    })
}

/// An export cut because Oblivion stopped, was locked, or the Safe closed.
pub fn export_stopped(destination: &std::path::Path, name: &str, operation: &str) -> String {
    format!(
        "Oblivion stopped, was locked, or the Safe was closed before the export finished. {}",
        export_outcome(destination, name, operation)
    )
}

/// Whether a copy had handed over every byte when Ctrl-C stopped it, from
/// the last progress it reported. Then the receiver may have finished it
/// ("Finalizing"), and only its record can say so (W-209).
pub fn sent_everything(
    last: Option<(oblivion_transfer::native_file_events::Phase, u64)>,
    total: u64,
) -> bool {
    last.is_some_and(|(phase, bytes)| {
        phase == oblivion_transfer::native_file_events::Phase::Finalizing || bytes >= total
    })
}

/// What Ctrl-C at a console left of an import that had started, with the
/// exact commands for its record (W-209). Before every byte was sent the
/// Safe cannot have published it; after that, only its record knows.
pub fn import_interrupted(safe_id: &str, operation: &str, finishing: bool) -> String {
    let status = format!("`oblivion files status --safe {safe_id} --operation {operation}`");
    let discard = format!("`oblivion files discard --safe {safe_id} --operation {operation}`");
    if finishing {
        return format!(
            "Import stopped while the Safe was finishing it, so it may be complete. {status} shows whether it is; remove an unfinished copy with {discard}."
        );
    }
    format!(
        "Import stopped. Nothing was published. {status} shows what is left in the Safe; remove it with {discard}."
    )
}

/// What Ctrl-C at a console left of an export that had started (W-209). A
/// copy already in the destination gets the exact status command for its
/// record; otherwise the destination itself says what is left.
pub fn export_interrupted(
    destination: &std::path::Path,
    name: &str,
    safe_id: &str,
    operation: &str,
) -> String {
    let published = destination.join(name);
    if std::fs::symlink_metadata(&published).is_err() {
        return format!(
            "Export stopped. {}",
            export_outcome(destination, name, operation)
        );
    }
    format!(
        "Export stopped. {} exists. Check it with `oblivion files status --safe {safe_id} --operation {operation} --destination {}` before you use it.",
        published.display(),
        crate::file_review::shown(&destination.to_string_lossy())
    )
}

/// What an export removed of what earlier exports left in its folder. One
/// killed after its copy reached the folder had finished: only its working
/// files were left. One discarded left only its record.
pub fn leftovers_removed(
    leftovers: oblivion_transfer::stream::Leftovers,
    destination: &std::path::Path,
) -> Vec<String> {
    let earlier = |count: usize| {
        if count == 1 {
            "an earlier export".to_string()
        } else {
            format!("{count} earlier exports")
        }
    };
    let mut lines = Vec::new();
    if leftovers.unfinished > 0 {
        lines.push(format!(
            "Oblivion removed unfinished files that {} left in {}. {} stopped before {} finished.",
            earlier(leftovers.unfinished),
            destination.join(".oblivion-transfers").display(),
            if leftovers.unfinished == 1 {
                "That export was"
            } else {
                "Those exports were"
            },
            if leftovers.unfinished == 1 {
                "it"
            } else {
                "they"
            },
        ));
    }
    if leftovers.finished > 0 {
        lines.push(format!(
            "Oblivion removed the working files of {} that had finished.",
            earlier(leftovers.finished)
        ));
    }
    // L-504: a discard the person ran left only its record. It was no
    // unfinished export.
    if leftovers.discarded > 0 {
        let one = leftovers.discarded == 1;
        lines.push(format!(
            "Oblivion removed the {} of {} that {} discarded.",
            if one { "record" } else { "records" },
            earlier(leftovers.discarded),
            if one { "was" } else { "were" },
        ));
    }
    lines
}

/// What a Windows import leaves behind, said in its review.
pub const WINDOWS_STREAMS: &str = "Only the contents of each file are copied. Windows alternate data streams, such as the mark on downloaded files, are not.";

/// A source a Windows import cannot read, named before the operation starts:
/// a path with nothing at it, or an entry whose name Windows cannot open (a
/// device name such as CON, or a name ending in a dot or a space). Links are
/// not followed, and the walk stops after the copy's own entry limit; the
/// copy itself still checks every entry it reads.
pub fn unreadable_windows_source(paths: &[std::path::PathBuf]) -> Option<String> {
    let mut pending = Vec::new();
    for path in paths {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Some(format!(
                    "There is nothing at {}. Nothing was copied. Check the path, then run the command again. (source_not_found)",
                    crate::file_review::shown(&path.to_string_lossy())
                ));
            }
            Ok(metadata) => pending.push((path.clone(), metadata.is_dir())),
            Err(_) => {}
        }
    }
    let mut visited = 0;
    while let Some((path, folder)) = pending.pop() {
        if let Some(reason) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(windows_name_problem)
        {
            return Some(format!(
                "{} cannot be read on Windows: {reason}. Nothing was copied. Rename it, or leave it out of the copy. (invalid_source_name)",
                crate::file_review::shown(&path.to_string_lossy())
            ));
        }
        visited += 1;
        if !folder || visited > oblivion_transfer::MAX_ENTRIES {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
            pending.push((entry.path(), folder));
        }
    }
    None
}

/// Why Windows cannot open a file or folder with this name, if it cannot.
fn windows_name_problem(name: &str) -> Option<&'static str> {
    if name.ends_with(['.', ' ']) {
        return Some("its name ends with a dot or a space");
    }
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let device = matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        stem.len() == 4
            && stem[..3].eq_ignore_ascii_case(prefix)
            && matches!(stem.as_bytes()[3], b'1'..=b'9')
    });
    device.then_some("its name is a Windows device name")
}

#[cfg(test)]
mod tests {
    use super::{
        export_interrupted, import_interrupted, sent_everything, unreadable_windows_source,
        windows_name_problem,
    };
    use oblivion_transfer::native_file_events::Phase;

    #[test]
    fn ctrl_c_during_a_copy_claims_only_what_its_record_can_confirm() {
        // W-209: until every byte is sent the Safe cannot publish the import.
        assert!(!sent_everything(None, 10));
        assert!(!sent_everything(Some((Phase::Copying, 0)), 10));
        assert!(!sent_everything(Some((Phase::Copying, 9)), 10));
        // Every byte handed over, or "Finalizing": it may have finished.
        assert!(sent_everything(Some((Phase::Copying, 10)), 10));
        assert!(sent_everything(Some((Phase::Finalizing, 10)), 10));
        assert!(sent_everything(Some((Phase::Copying, 0)), 0));
        let safe = "4c73d68b".repeat(4);
        let operation = "3cb71449".repeat(4);
        assert_eq!(
            import_interrupted(&safe, &operation, false),
            format!(
                "Import stopped. Nothing was published. `oblivion files status --safe {safe} --operation {operation}` shows what is left in the Safe; remove it with `oblivion files discard --safe {safe} --operation {operation}`."
            )
        );
        assert_eq!(
            import_interrupted(&safe, &operation, true),
            format!(
                "Import stopped while the Safe was finishing it, so it may be complete. `oblivion files status --safe {safe} --operation {operation}` shows whether it is; remove an unfinished copy with `oblivion files discard --safe {safe} --operation {operation}`."
            )
        );
    }

    #[test]
    fn ctrl_c_during_an_export_names_the_status_command_for_a_published_copy() {
        let root = std::env::temp_dir().join(format!("ob-ctrl-c-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let safe = "4c73d68b".repeat(4);
        let operation = "3cb71449".repeat(4);
        assert_eq!(
            export_interrupted(&root, "project", &safe, &operation),
            "Export stopped. Nothing was exported. Oblivion removed the unfinished files."
        );
        std::fs::create_dir(root.join(".oblivion-transfers")).unwrap();
        std::fs::create_dir(root.join(".oblivion-transfers").join(&operation)).unwrap();
        assert_eq!(
            export_interrupted(&root, "project", &safe, &operation),
            format!(
                "Export stopped. Nothing was exported, but Oblivion could not remove the unfinished files in {}. Delete that folder, or export to the same folder again, which removes them.",
                root.join(".oblivion-transfers").display()
            )
        );
        // W-209: Ctrl-C during "Finalizing" can come after the copy reached
        // the folder; its record, not this command, says whether it is whole.
        std::fs::create_dir(root.join("project")).unwrap();
        assert_eq!(
            export_interrupted(&root, "project", &safe, &operation),
            format!(
                "Export stopped. {} exists. Check it with `oblivion files status --safe {safe} --operation {operation} --destination \"{}\"` before you use it.",
                root.join("project").display(),
                root.display()
            )
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn windows_device_names_and_trailing_dots_are_named() {
        for name in ["CON", "con.txt", "Lpt1", "COM9.log", "AUX", "nul.tar.gz"] {
            assert_eq!(
                windows_name_problem(name),
                Some("its name is a Windows device name"),
                "{name}"
            );
        }
        for name in ["notes.", "notes ", "."] {
            assert_eq!(
                windows_name_problem(name),
                Some("its name ends with a dot or a space"),
                "{name}"
            );
        }
        for name in [
            "CONSOLE",
            "COM10",
            "LPT0",
            "context.txt",
            "report.pdf",
            "com",
        ] {
            assert_eq!(windows_name_problem(name), None, "{name}");
        }
    }

    #[test]
    fn a_missing_source_or_a_bad_name_inside_a_folder_is_named() {
        let root = std::env::temp_dir().join(format!("ob-windows-source-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("project/deep")).unwrap();
        std::fs::write(root.join("project/readme.md"), b"x").unwrap();
        assert_eq!(unreadable_windows_source(&[root.join("project")]), None);
        let missing = root.join("missing");
        assert_eq!(
            unreadable_windows_source(&[root.join("project"), missing.clone()]).unwrap(),
            format!(
                "There is nothing at \"{}\". Nothing was copied. Check the path, then run the command again. (source_not_found)",
                missing.display()
            )
        );
        let device_named = root.join("project").join("deep").join("CON");
        // Windows opens "CON" as the console unless the path is verbatim.
        let created = if cfg!(windows) {
            std::path::PathBuf::from(format!(r"\\?\{}", device_named.display()))
        } else {
            device_named.clone()
        };
        std::fs::write(&created, b"x").unwrap();
        assert_eq!(
            unreadable_windows_source(&[root.join("project")]).unwrap(),
            format!(
                "\"{}\" cannot be read on Windows: its name is a Windows device name. Nothing was copied. Rename it, or leave it out of the copy. (invalid_source_name)",
                device_named.display()
            )
        );
        std::fs::remove_file(&created).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }
}
