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
    let mut replace = false;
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
            "--replace" => replace = true,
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
    if replace && device.is_some() {
        return Err("USB copies use their own operation folder; omit --replace.".into());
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
        replace,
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
    /// Explicit replace choice for an existing regular destination file.
    /// Without it a conflict is always refused.
    pub replace: bool,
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

/// Said for an export's status, recovery or discard in a folder that is not
/// on this computer's drives: no export can have written there.
pub const NETWORK_FOLDER: &str = "Oblivion copies only from and to folders on this computer's drives, not network paths, so no export can be in this folder. Give the folder on this computer that you exported to. (local_drive_path_required)";

/// W-505: why a path typed for a Windows copy, or for an export's records,
/// cannot name anything Oblivion uses there, said before anything is
/// offered, copied or read. It is checked as typed because resolving it
/// turns a device name such as `C:\x\nul` into the device `\\.\nul`; check
/// the resolved path with [`windows_resolved_path`] too. `copy` ends the text
/// for a copy, which then copied nothing; otherwise for an export's records.
pub fn windows_typed_path_refusal(typed: &str, copy: bool) -> Option<String> {
    if windows_network_path(typed) {
        return Some(if copy { NETWORK_PATH } else { NETWORK_FOLDER }.into());
    }
    let names = match typed.as_bytes() {
        [drive, b':', ..] if drive.is_ascii_alphabetic() => &typed[2..],
        _ => typed,
    };
    names
        .split(['\\', '/'])
        .find_map(|name| windows_name_refusal(name, copy, false))
}

/// W-505: the path that the Windows endpoints open for a path resolved by
/// std::path::absolute, or why they would refuse it once the copy began.
/// A trailing or repeated backslash names the same folder, so it is dropped
/// rather than refused. Resolving already dropped a dot or a space at the end
/// of the last name, as Windows does; any name still ending in one is
/// refused, as the endpoints refuse it.
pub fn windows_resolved_path(
    resolved: &str,
    copy: bool,
) -> std::result::Result<std::path::PathBuf, String> {
    let local =
        matches!(resolved.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic());
    if !local {
        let network = if copy { NETWORK_PATH } else { NETWORK_FOLDER };
        return Err(resolved
            .strip_prefix(r"\\.\")
            .and_then(|device| windows_name_refusal(device, copy, true))
            .unwrap_or_else(|| network.into()));
    }
    let names: Vec<_> = resolved[3..]
        .split('\\')
        .filter(|name| !name.is_empty())
        .collect();
    if let Some(refusal) = names
        .iter()
        .find_map(|name| windows_name_refusal(name, copy, true))
    {
        return Err(refusal);
    }
    Ok(format!("{}{}", &resolved[..3], names.join("\\")).into())
}

/// W-505: a path typed for a copy on Mac or Linux with a name over 255 bytes,
/// which the system refuses to look up, said before anything is offered or
/// copied instead of its raw error. `copy` ends the text as for Windows.
pub fn unix_typed_path_refusal(typed: &str, copy: bool) -> Option<String> {
    let name = typed.split('/').find(|name| name.len() > 255)?;
    Some(format!(
        "The name {} is longer than this system allows (255 bytes, where a letter such as é or 中 counts 2 or 3). {} (invalid_path)",
        crate::file_review::shown(&brief(name, 32, 0)),
        typed_ending(copy)
    ))
}

/// Why Windows cannot use one name of a path, as the whole text, with the
/// code of the endpoint's first refusal. `trailing`: whether a dot or a space
/// at its end counts, which resolving may drop.
fn windows_name_refusal(name: &str, copy: bool, trailing: bool) -> Option<String> {
    let problem = name_problem(name, true, trailing)?;
    let shown = crate::file_review::shown(name);
    let text = match problem {
        NameProblem::Invisible => {
            format!("The name {shown} has an invisible character that changes how text is shown.")
        }
        // Typed paths are split at every backslash.
        NameProblem::Backslash | NameProblem::NotText => {
            format!("The name {shown} cannot be used.")
        }
        NameProblem::Long | NameProblem::LongForWindows => format!(
            "The name {} is {}.",
            crate::file_review::shown(&brief(name, 32, 0)),
            problem.limit()
        ),
        NameProblem::Character => format!(
            "The name {shown} has a character Windows does not allow in names (? * < > | \" :)."
        ),
        NameProblem::Device => format!("{shown} is a name Windows keeps for devices."),
        NameProblem::Trailing => format!(
            "The name {shown} ends with a dot or a space, which Windows does not allow there."
        ),
    };
    Some(format!(
        "{text} {} ({})",
        typed_ending(copy),
        problem.code()
    ))
}

/// How a refusal of a typed path ends: for a copy, which copied nothing, or
/// for an export's records.
fn typed_ending(copy: bool) -> &'static str {
    if copy {
        "Choose another name. Nothing was copied."
    } else {
        "No export can be in a folder with this name. Give the folder you exported to."
    }
}

/// W-505: a rule of a copy's endpoint that one name breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NameProblem {
    /// A control or direction character: a path rule of every endpoint.
    Invisible,
    /// A path rule of every endpoint; Mac and Linux allow it in names.
    Backslash,
    /// Over 255 bytes, a path rule of every endpoint.
    Long,
    /// Over 255 bytes and over the 255 UTF-16 units Windows allows.
    LongForWindows,
    /// Not Unicode text, which no endpoint can list.
    NotText,
    /// One of `<>:"|?*`, a Windows name rule.
    Character,
    /// A device name such as CON, a Windows name rule.
    Device,
    /// A dot or a space at the end, a Windows name rule.
    Trailing,
}

impl NameProblem {
    fn code(self) -> &'static str {
        match self {
            Self::Invisible
            | Self::Backslash
            | Self::Long
            | Self::LongForWindows
            | Self::NotText => "invalid_path",
            Self::Character | Self::Device | Self::Trailing => "unsupported_windows_name",
        }
    }

    fn limit(self) -> &'static str {
        if self == Self::LongForWindows {
            "longer than Windows allows (255 characters)"
        } else {
            "longer than Oblivion copies (255 bytes, where a letter such as é or 中 counts 2 or 3)"
        }
    }
}

/// The first rule of a copy's endpoint that a name breaks, in the endpoint's
/// order: the path rules of every endpoint (invisible characters, a
/// backslash, 255 bytes), then with `windows` the Windows name rules.
fn name_problem(name: &str, windows: bool, trailing: bool) -> Option<NameProblem> {
    Some(
        if name.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        }) {
            NameProblem::Invisible
        } else if name.contains('\\') {
            NameProblem::Backslash
        } else if name.len() > 255 {
            if windows && name.encode_utf16().count() > 255 {
                NameProblem::LongForWindows
            } else {
                NameProblem::Long
            }
        } else if !windows {
            return None;
        } else if name.contains(['<', '>', ':', '"', '|', '?', '*']) {
            NameProblem::Character
        } else if windows_device_name(name) {
            NameProblem::Device
        } else if trailing && name.ends_with(['.', ' ']) {
            NameProblem::Trailing
        } else {
            return None;
        },
    )
}

/// A long name or path, shortened so it does not bury the sentence: its
/// first `head` and last `tail` characters.
fn brief(text: &str, head: usize, tail: usize) -> String {
    let count = text.chars().count();
    if count <= head + tail + 1 {
        return text.into();
    }
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(count - tail).collect();
    format!("{start}…{end}")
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
                "Delete files in {what}, or make it larger while it stays open with oblivion safe grow {name} MIB."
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
/// a path with nothing at it, or a name inside a selected folder that the
/// Windows endpoint refuses (see [`refused_inner_name`]).
pub fn unreadable_windows_source(paths: &[std::path::PathBuf]) -> Option<String> {
    let mut folders = Vec::new();
    for path in paths {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Some(format!(
                    "There is nothing at {}. Nothing was copied. Check the path, then run the command again. (source_not_found)",
                    crate::file_review::shown(&path.to_string_lossy())
                ));
            }
            Ok(metadata) => folders.push(metadata.is_dir()),
            Err(_) => folders.push(false),
        }
    }
    inner_names(paths, &folders, true)
}

/// W-505: a name inside a selected folder that the copy's endpoint would
/// refuse once the copy began, named before anything is offered or copied,
/// with how many more there are. `windows`: the Windows endpoint's rules,
/// which add Windows' name rules to the path rules of every endpoint. Paths
/// with nothing at them are left to the copy.
pub fn refused_inner_name(paths: &[std::path::PathBuf], windows: bool) -> Option<String> {
    let folders: Vec<_> = paths
        .iter()
        .map(|path| std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()))
        .collect();
    inner_names(paths, &folders, windows)
}

/// One pass over the selected folders in the copy's own order (selections as
/// given, names sorted, each folder before what follows it). The kind of each
/// entry comes with its folder's listing, so nothing is opened or stat'ed per
/// entry. Links are skipped, as the copy skips them, and the walk stops after
/// the copy's own entry limit; the copy itself still checks what it reads.
fn inner_names(paths: &[std::path::PathBuf], folders: &[bool], windows: bool) -> Option<String> {
    // Several selections are copied inside one folder named "selection".
    let (above, above_bytes) = if paths.len() > 1 {
        (1, "selection/".len())
    } else {
        (0, 0)
    };
    let mut pending = Vec::new();
    for (index, path) in paths.iter().enumerate().rev() {
        // A path inside another selected folder is copied once, with it.
        let covered = paths.iter().enumerate().any(|(other, parent)| {
            (other < index && parent == path) || (parent != path && path.starts_with(parent))
        });
        if let (false, true, Some(name)) = (
            covered,
            folders[index],
            path.file_name().and_then(|name| name.to_str()),
        ) {
            pending.push((path.clone(), name.to_owned(), above + 1, true, false));
        }
    }
    let mut first = None;
    let mut more = 0usize;
    let mut visited = 0;
    while let Some((path, shown, depth, folder, link)) = pending.pop() {
        visited += 1;
        if visited > oblivion_transfer::MAX_ENTRIES {
            break;
        }
        // The selected folders' own names were checked as typed.
        let problem = if depth > above + 1 {
            match path.file_name().and_then(|name| name.to_str()) {
                None => Some(InnerProblem::Name(NameProblem::NotText)),
                Some(_) if link => None,
                Some(name) => name_problem(name, windows, true)
                    .map(InnerProblem::Name)
                    .or_else(|| (depth > 32).then_some(InnerProblem::Deep))
                    .or_else(|| {
                        (above_bytes + shown.len() > 4096).then_some(InnerProblem::PathLong)
                    }),
            }
        } else {
            None
        };
        if let Some(problem) = problem {
            if first.is_none() {
                first = Some((shown.clone(), problem));
            } else {
                more += 1;
            }
            // Everything inside a path that is too deep or too long is too.
            if !matches!(problem, InnerProblem::Name(_)) {
                continue;
            }
        }
        if !folder || link {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        let mut children: Vec<_> = entries
            .flatten()
            .map(|entry| {
                let kind = entry.file_type().ok();
                (
                    entry.file_name(),
                    entry.path(),
                    kind.is_some_and(|kind| kind.is_dir()),
                    kind.is_some_and(|kind| kind.is_symlink()),
                )
            })
            .collect();
        children.sort_by(|left, right| left.0.cmp(&right.0));
        for (name, path, folder, link) in children.into_iter().rev() {
            let shown = format!("{shown}/{}", name.to_string_lossy());
            pending.push((path, shown, depth + 1, folder, link));
        }
    }
    let (path, problem) = first?;
    let (what, code) = match problem {
        InnerProblem::Name(name) => (name.inner(), name.code()),
        InnerProblem::Deep => (
            "is inside more folders than Oblivion copies (32 names in one path)",
            "invalid_path",
        ),
        InnerProblem::PathLong => (
            "has a path longer than Oblivion copies (4096 bytes)",
            "invalid_path",
        ),
    };
    let (others, them) = match more {
        0 => (String::new(), "it"),
        1 => (", and 1 more name cannot be copied either".into(), "them"),
        more => (
            format!(", and {more} more names cannot be copied either"),
            "them",
        ),
    };
    let fix = match problem {
        InnerProblem::Name(_) => format!("Rename {them}"),
        _ => format!("Move {them} to a shorter path"),
    };
    Some(format!(
        "{} {what}{others}. {fix}, then copy again. Nothing was copied. ({code})",
        crate::file_review::shown(&brief(&path, 40, 40))
    ))
}

/// W-505: why the copy would refuse an entry inside a selected folder.
#[derive(Clone, Copy)]
enum InnerProblem {
    Name(NameProblem),
    /// More than 32 names in its path.
    Deep,
    /// More than 4096 bytes in its path.
    PathLong,
}

impl NameProblem {
    /// What is wrong, said of a path inside the selection.
    fn inner(self) -> &'static str {
        match self {
            Self::Invisible => "has an invisible character that changes how text is shown",
            Self::Backslash => "has a backslash (\\) in its name, which Oblivion does not copy",
            Self::Long => {
                "has a name longer than Oblivion copies (255 bytes, where a letter such as é or 中 counts 2 or 3)"
            }
            Self::LongForWindows => "has a name longer than Windows allows (255 characters)",
            Self::NotText => "has a name that is not valid text, which Oblivion does not copy",
            Self::Character => "has a character Windows does not allow in names (? * < > | \" :)",
            Self::Device => "has a name Windows keeps for devices",
            Self::Trailing => {
                "has a name that ends with a dot or a space, which Windows does not allow there"
            }
        }
    }
}

/// A name Windows opens as a device, with any extension, as the Windows
/// endpoints judge it.
fn windows_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|number| {
            matches!(number.as_bytes(), [b'1'..=b'9']) || matches!(number, "¹" | "²" | "³")
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{
        NETWORK_FOLDER, NETWORK_PATH, NameProblem, export_interrupted, import_interrupted,
        name_problem, refused_inner_name, sent_everything, unix_typed_path_refusal,
        unreadable_windows_source, windows_resolved_path, windows_typed_path_refusal,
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
                name_problem(name, true, true),
                Some(NameProblem::Device),
                "{name}"
            );
            // Mac and Linux endpoints copy them.
            assert_eq!(name_problem(name, false, true), None, "{name}");
        }
        for name in ["notes.", "notes ", "."] {
            assert_eq!(
                name_problem(name, true, true),
                Some(NameProblem::Trailing),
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
            assert_eq!(name_problem(name, true, true), None, "{name}");
        }
    }

    /// W-505: a copy's path, or an export's folder for its records, that
    /// Windows or Oblivion cannot use is named in plain words before the copy,
    /// with the code the endpoint would have given.
    #[test]
    fn a_windows_path_that_cannot_be_used_says_why_before_the_copy() {
        let character = |name: &str, then: &str| {
            format!(
                "The name \"{name}\" has a character Windows does not allow in names (? * < > | \" :). {then} (unsupported_windows_name)"
            )
        };
        let copied = "Choose another name. Nothing was copied.";
        let records =
            "No export can be in a folder with this name. Give the folder you exported to.";
        assert_eq!(
            windows_typed_path_refusal(r"C:\Users\dev\run-pass5\out?3", true).unwrap(),
            character("out?3", copied)
        );
        assert_eq!(
            windows_typed_path_refusal(r"C:\Users\dev\run-pass5\out*3", false).unwrap(),
            character("out*3", records)
        );
        assert_eq!(
            windows_typed_path_refusal("exports/a|b", true).unwrap(),
            character("a|b", copied)
        );
        // The rest of a mistyped command after a quote that ended in \".
        assert_eq!(
            windows_typed_path_refusal(r#"C:\Users\dev\out3" --yes"#, true).unwrap(),
            character("out3\\\" --yes", copied)
        );
        assert_eq!(
            windows_typed_path_refusal(r"C:\Users\dev\run-pass5\nul", true).unwrap(),
            "\"nul\" is a name Windows keeps for devices. Choose another name. Nothing was copied. (unsupported_windows_name)"
        );
        assert_eq!(
            windows_typed_path_refusal(r"D:\Com1.log\exports", false).unwrap(),
            format!(
                "\"Com1.log\" is a name Windows keeps for devices. {records} (unsupported_windows_name)"
            )
        );
        // The endpoint's path rules come first, with their own code.
        let invisible = |name: &str, then: &str| {
            format!(
                "The name \"{name}\" has an invisible character that changes how text is shown. {then} (invalid_path)"
            )
        };
        assert_eq!(
            windows_typed_path_refusal("C:\\Users\\dev\\report\u{202e}fdp.exe", true).unwrap(),
            invisible("report\\u{202e}fdp.exe", copied)
        );
        assert_eq!(
            windows_typed_path_refusal("C:\\Users\\\u{2066}dev\u{2069}\\out3", false).unwrap(),
            invisible("\\u{2066}dev\\u{2069}", records)
        );
        assert_eq!(
            windows_typed_path_refusal("C:\\Users\\dev\\out\u{200f}3?", true).unwrap(),
            invisible("out\\u{200f}3?", copied)
        );
        assert_eq!(
            windows_typed_path_refusal("C:\\Users\\dev\\out\t3", true).unwrap(),
            invisible("out\\t3", copied)
        );
        let long = format!("C:\\Users\\{}\\out3", "a".repeat(256));
        assert_eq!(
            windows_typed_path_refusal(&long, true).unwrap(),
            format!(
                "The name \"{}…\" is longer than Windows allows (255 characters). {copied} (invalid_path)",
                "a".repeat(32)
            )
        );
        // Windows allows 255 characters, Oblivion 255 bytes.
        let wide = format!("C:\\Users\\{}", "中".repeat(86));
        assert_eq!(
            windows_typed_path_refusal(&wide, false).unwrap(),
            format!(
                "The name \"{}…\" is longer than Oblivion copies (255 bytes, where a letter such as é or 中 counts 2 or 3). {records} (invalid_path)",
                "中".repeat(32)
            )
        );
        for name in ["a".repeat(255), "中".repeat(85), "é".repeat(127)] {
            let typed = format!("C:\\Users\\{name}");
            assert_eq!(windows_typed_path_refusal(&typed, true), None, "{typed}");
            assert!(windows_resolved_path(&typed, true).is_ok(), "{typed}");
        }
        assert_eq!(
            windows_resolved_path(&format!("C:\\Users\\{}", "é".repeat(128)), true).unwrap_err(),
            format!(
                "The name \"{}…\" is longer than Oblivion copies (255 bytes, where a letter such as é or 中 counts 2 or 3). {copied} (invalid_path)",
                "é".repeat(32)
            )
        );
        assert_eq!(
            windows_typed_path_refusal(r"\\server\share\exports", true).unwrap(),
            NETWORK_PATH
        );
        assert_eq!(
            windows_typed_path_refusal(r"\\server\share\exports", false).unwrap(),
            NETWORK_FOLDER
        );
        // Windows itself drops a dot or a space at the end of the last name,
        // and resolves . and .. before the endpoint sees them.
        for typed in [
            r"C:\Users\dev\out3",
            r"C:\Users\dev\out3\",
            r"C:\Users\dev\out3.",
            r"..\out3",
            r"C:out3",
            "C:/Users/dev/My Exports",
            r"C:\",
        ] {
            assert_eq!(windows_typed_path_refusal(typed, true), None, "{typed}");
        }

        // What std::path::absolute gives on Windows for those that pass.
        assert_eq!(
            windows_resolved_path(r"C:\Users\dev\out3\", true).unwrap(),
            std::path::PathBuf::from(r"C:\Users\dev\out3")
        );
        assert_eq!(
            windows_resolved_path(r"C:\Users\\dev\out3\\", false).unwrap(),
            std::path::PathBuf::from(r"C:\Users\dev\out3")
        );
        assert_eq!(
            windows_resolved_path(r"C:\", true).unwrap(),
            std::path::PathBuf::from(r"C:\")
        );
        assert_eq!(
            windows_resolved_path(r"\\.\nul", true).unwrap_err(),
            "\"nul\" is a name Windows keeps for devices. Choose another name. Nothing was copied. (unsupported_windows_name)"
        );
        assert_eq!(
            windows_resolved_path(r"C:\Users\dev \out3", true).unwrap_err(),
            "The name \"dev \" ends with a dot or a space, which Windows does not allow there. Choose another name. Nothing was copied. (unsupported_windows_name)"
        );
        // A relative path in a network folder resolves to that folder.
        assert_eq!(
            windows_resolved_path(r"\\server\share\out3", false).unwrap_err(),
            NETWORK_FOLDER
        );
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
        // W-505: named from the selection, with the endpoint's code.
        assert_eq!(
            unreadable_windows_source(&[root.join("project")]).unwrap(),
            "\"project/deep/CON\" has a name Windows keeps for devices. Rename it, then copy again. Nothing was copied. (unsupported_windows_name)"
        );
        // Mac and Linux copy it.
        assert_eq!(refused_inner_name(&[root.join("project")], false), None);
        std::fs::remove_file(&created).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// W-505: a name inside a selected folder that the copy would refuse is
    /// named from the selection, with how many more there are, before
    /// anything is offered or copied, by the rules of each endpoint.
    #[cfg(unix)]
    #[test]
    fn a_bad_name_inside_a_selected_folder_is_named_before_the_copy() {
        let root = std::env::temp_dir().join(format!("ob-inner-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let photos = root.join("photos");
        std::fs::create_dir_all(&photos).unwrap();
        std::fs::write(photos.join("ok.txt"), b"x").unwrap();
        assert_eq!(refused_inner_name(&[photos.clone()], false), None);
        std::fs::write(photos.join("report\u{202e}fdp.exe"), b"x").unwrap();
        let one = r#""photos/report\u{202e}fdp.exe" has an invisible character that changes how text is shown. Rename it, then copy again. Nothing was copied. (invalid_path)"#;
        for windows in [false, true] {
            assert_eq!(refused_inner_name(&[photos.clone()], windows).unwrap(), one);
        }
        assert_eq!(unreadable_windows_source(&[photos.clone()]).unwrap(), one);
        // Only Windows refuses device names and a dot at the end; every
        // endpoint refuses a backslash in a name.
        std::fs::create_dir(photos.join("sub")).unwrap();
        std::fs::write(photos.join("sub/CON"), b"x").unwrap();
        std::fs::write(photos.join("sub/notes."), b"x").unwrap();
        std::fs::write(photos.join("x\\y"), b"x").unwrap();
        // Links are left out of the copy, so their names do not count.
        std::os::unix::fs::symlink("ok.txt", photos.join("z\u{2066}link")).unwrap();
        let several = |more: &str| {
            format!(
                r#""photos/report\u{{202e}}fdp.exe" has an invisible character that changes how text is shown, and {more} cannot be copied either. Rename them, then copy again. Nothing was copied. (invalid_path)"#
            )
        };
        assert_eq!(
            refused_inner_name(&[photos.clone()], false).unwrap(),
            several("1 more name")
        );
        assert_eq!(
            refused_inner_name(&[photos.clone()], true).unwrap(),
            several("3 more names")
        );
        // A folder inside a selected one, or selected twice, counts once;
        // a selected file has no names inside.
        assert_eq!(
            refused_inner_name(
                &[
                    photos.clone(),
                    photos.join("sub"),
                    photos.clone(),
                    photos.join("ok.txt")
                ],
                true
            )
            .unwrap(),
            several("3 more names")
        );
        assert_eq!(refused_inner_name(&[photos.join("ok.txt")], true), None);
        assert_eq!(
            refused_inner_name(&[photos.join("sub")], true).unwrap(),
            r#""sub/CON" has a name Windows keeps for devices, and 1 more name cannot be copied either. Rename them, then copy again. Nothing was copied. (unsupported_windows_name)"#
        );
        // 32 names in a path are copied, 33 are not, nor anything below.
        let mut deep = root.join("deep");
        for index in 2..=31 {
            deep = deep.join(format!("d{index}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("f"), b"x").unwrap();
        assert_eq!(refused_inner_name(&[root.join("deep")], false), None);
        let too_deep = |last: &str, rest: &str| {
            format!(
                "/{last}\" is inside more folders than Oblivion copies (32 names in one path){rest}, then copy again. Nothing was copied. (invalid_path)"
            )
        };
        // With several selections, the copy adds the folder "selection".
        let text = refused_inner_name(&[root.join("deep"), photos.join("ok.txt")], false).unwrap();
        assert!(
            text.starts_with("\"deep/d2/d3/") && text.contains('…'),
            "{text}"
        );
        assert!(
            text.ends_with(&too_deep("d31/f", ". Move it to a shorter path")),
            "{text}"
        );
        std::fs::create_dir_all(deep.join("d32/d33")).unwrap();
        std::fs::write(deep.join("d32/d33/h"), b"x").unwrap();
        std::fs::write(deep.join("d32/g"), b"x").unwrap();
        let text = refused_inner_name(&[root.join("deep")], false).unwrap();
        assert!(
            text.ends_with(&too_deep(
                "d32/d33",
                ", and 1 more name cannot be copied either. Move them to a shorter path"
            )),
            "{text}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// W-505: names over 255 bytes, and the Windows limit of 255 characters.
    #[test]
    fn a_name_over_the_limits_is_named_before_the_copy() {
        assert_eq!(
            name_problem(&"é".repeat(128), false, true),
            Some(NameProblem::Long)
        );
        assert_eq!(
            name_problem(&"é".repeat(128), true, true),
            Some(NameProblem::Long)
        );
        assert_eq!(
            name_problem(&"a".repeat(256), true, true),
            Some(NameProblem::LongForWindows)
        );
        assert_eq!(name_problem(&"é".repeat(127), false, true), None);
        assert_eq!(
            name_problem("a\\b", false, true),
            Some(NameProblem::Backslash)
        );
        assert_eq!(
            unix_typed_path_refusal(&format!("/Users/dev/{}/out3", "a".repeat(256)), false)
                .unwrap(),
            format!(
                "The name \"{}…\" is longer than this system allows (255 bytes, where a letter such as é or 中 counts 2 or 3). No export can be in a folder with this name. Give the folder you exported to. (invalid_path)",
                "a".repeat(32)
            )
        );
        assert_eq!(
            unix_typed_path_refusal(&format!("out/{}", "é".repeat(128)), true).unwrap(),
            format!(
                "The name \"{}…\" is longer than this system allows (255 bytes, where a letter such as é or 中 counts 2 or 3). Choose another name. Nothing was copied. (invalid_path)",
                "é".repeat(32)
            )
        );
        for typed in [
            format!("/Users/dev/{}", "a".repeat(255)),
            format!("{}/", "é".repeat(127)),
            "/Users/dev/out?3/nul/".into(),
        ] {
            assert_eq!(unix_typed_path_refusal(&typed, true), None, "{typed}");
        }
    }
}
