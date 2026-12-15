//! First-use clients that Oblivion may not ship, such as Claude Code.
//!
//! The desktop installer downloads each pinned package from its official
//! registry, checks its SHA-512 against the lock built into this program and
//! keeps one read-only disk image beside the runtime. The runtime gives that
//! disk to every Safe that runs agents, and the Safe installs the client from
//! it the first time it is used. A Safe checks the SHA-512 again against its
//! own image lock. See script/oblivion/install-agents.py for the guest side.
//! Only the Mac runtime attaches the disk today; elsewhere a Safe downloads it.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use crate::control::Result;
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const LOCK: &str = include_str!("../../../script/oblivion/install-agents.json");
const MAGIC: &[u8] = b"OBLIVION-CLIENT-CACHE-1\n";
const HEADER: u64 = 4096;
const LIMIT: u64 = 512 * 1024 * 1024;
/// The guest reads this as the disk's virtio serial.
pub(super) const SERIAL: &str = "oblivion-clients";

struct Pinned {
    name: String,
    version: String,
    architecture: &'static str,
    package: String,
    url: String,
    integrity: String,
    terms: String,
}

impl Pinned {
    fn read(lock: &str) -> Result<Self> {
        let lock: Value = serde_json::from_str(lock)?;
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            _ => return Err("unsupported_client_architecture".into()),
        };
        let metadata = &lock["agents"]["claude"];
        let source = &metadata["architectures"][architecture];
        let text = |value: &Value| value.as_str().map(str::to_owned).ok_or("invalid_client_lock");
        let pinned = Self {
            name: text(&metadata["name"])?,
            version: text(&metadata["version"])?,
            architecture,
            package: text(&source["package"])?,
            url: text(&source["url"])?,
            integrity: text(&source["integrity"])?,
            terms: text(&metadata["distribution"]["integration_url"])?,
        };
        if lock["version"] != 1
            || metadata["distribution"]["delivery"] != "first-use"
            || !pinned.url.starts_with("https://registry.npmjs.org/")
            || !pinned.integrity.starts_with("sha512-")
            || !pinned.version.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
        {
            return Err("invalid_client_lock".into());
        }
        Ok(pinned)
    }

    fn identity(&self) -> Value {
        json!({
            "agent": "claude",
            "architecture": self.architecture,
            "integrity": self.integrity,
            "package": self.package,
            "version": self.version,
        })
    }

    fn file_name(&self) -> String {
        format!("claude-{}-linux-{}.img", self.version, self.architecture)
    }
}

fn directory(root: &Path) -> PathBuf {
    root.join("clients")
}

/// The disk image for the runtime, when it holds this build's pinned client.
pub(super) fn ready(root: &Path) -> Option<PathBuf> {
    ready_with(root, LOCK)
}

fn ready_with(root: &Path, lock: &str) -> Option<PathBuf> {
    let pinned = Pinned::read(lock).ok()?;
    let path = directory(root).join(pinned.file_name());
    let info = fs::symlink_metadata(&path).ok()?;
    if !info.is_file()
        || info.uid() != unsafe { libc::getuid() }
        || info.mode() & 0o022 != 0
        || info.len() % HEADER != 0
    {
        return None;
    }
    let mut header = vec![0; HEADER as usize];
    fs::File::open(&path).ok()?.read_exact(&mut header).ok()?;
    let line = header.strip_prefix(MAGIC)?;
    let end = line.iter().position(|byte| *byte == b'\n')?;
    if line[end + 1..].iter().any(|byte| *byte != 0) {
        return None;
    }
    let mut value: Value = serde_json::from_slice(&line[..end]).ok()?;
    let size = value.as_object_mut()?.remove("size")?.as_u64()?;
    (value == pinned.identity() && 0 < size && size <= LIMIT && HEADER + size <= info.len()).then_some(path)
}

/// Download the pinned client unless the runtime already has it. This is never
/// fatal: without the image, a Safe downloads the client through its own network.
pub(super) fn ensure(root: &Path) {
    match ensure_with(root, LOCK, &download) {
        Ok(_) => {}
        Err(error) => eprintln!(
            "Claude Code was not downloaded ({error}).\nEach Safe will download it through its own network the first time you start Claude there.\nTo download it now, install Oblivion again while online."
        ),
    }
}

fn ensure_with(root: &Path, lock: &str, fetch: &dyn Fn(&str, &Path) -> Result<()>) -> Result<bool> {
    let pinned = Pinned::read(lock)?;
    let directory = directory(root);
    super::private_directory(&directory)?;
    let downloaded = if ready_with(root, lock).is_some() {
        false
    } else {
        eprintln!(
            "Downloading {} {} from the official npm registry (about 130 MB).\nOblivion does not include it. Each Safe installs this copy the first time you start Claude there.\nIts own terms apply: {}",
            pinned.name, pinned.version, pinned.terms
        );
        let partial = directory.join(format!(".download-{}", super::random_id()?));
        let image = directory.join(format!(".image-{}", super::random_id()?));
        let result = fetch(&pinned.url, &partial).and_then(|()| write_image(&pinned, &partial, &image));
        let _ = fs::remove_file(&partial);
        if let Err(error) = result {
            let _ = fs::remove_file(&image);
            return Err(error);
        }
        fs::rename(&image, directory.join(pinned.file_name()))?;
        fs::File::open(&directory)?.sync_all()?;
        true
    };
    // Only the current client stays: older versions and interrupted downloads go.
    let current = directory.join(pinned.file_name());
    for (index, entry) in fs::read_dir(&directory)?.enumerate() {
        if index >= 64 {
            break;
        }
        let path = entry?.path();
        let ours = path.file_name().and_then(|name| name.to_str()).is_some_and(|name| {
            name.starts_with(".download-") || name.starts_with(".image-") || name.starts_with("claude-") && name.ends_with(".img")
        });
        if path != current && ours && fs::symlink_metadata(&path)?.is_file() {
            fs::remove_file(&path)?;
        }
    }
    Ok(downloaded)
}

fn write_image(pinned: &Pinned, archive: &Path, image: &Path) -> Result<()> {
    let mut source = fs::File::open(archive)?;
    let size = source.metadata()?.len();
    if size == 0 || size > LIMIT {
        return Err("Claude Code download has an unexpected size".into());
    }
    let mut digest = Sha512::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    let integrity = format!("sha512-{}", base64::engine::general_purpose::STANDARD.encode(digest.finalize()));
    if integrity != pinned.integrity {
        return Err("Claude Code download differs from the pinned package".into());
    }
    let mut identity = pinned.identity();
    identity["size"] = json!(size);
    let mut header = MAGIC.to_vec();
    serde_json::to_writer(&mut header, &identity)?;
    header.push(b'\n');
    if header.len() as u64 > HEADER {
        return Err("invalid_client_header".into());
    }
    header.resize(HEADER as usize, 0);
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(image)?;
    output.write_all(&header)?;
    let mut source = fs::File::open(archive)?;
    let copied = std::io::copy(&mut source, &mut output)?;
    if copied != size {
        return Err("Claude Code download changed while it was copied".into());
    }
    // Virtualization.framework attaches whole sectors.
    output.write_all(&vec![0; ((HEADER - size % HEADER) % HEADER) as usize])?;
    output.sync_all()?;
    Ok(())
}

/// macOS includes curl; the bootstrap that installs Oblivion uses it too.
fn download(url: &str, output: &Path) -> Result<()> {
    let mut command = Command::new("/usr/bin/curl");
    // -q ignores ~/.curlrc. No redirect is followed; the SHA-512 decides.
    command.args(["-q", "--proto", "=https", "--tlsv1.2", "--fail", "--show-error"]);
    command.args(["--max-filesize", &LIMIT.to_string(), "--max-time", "1800", "--output"]);
    command.arg(output).arg(url);
    command.arg(if std::io::stderr().is_terminal() { "--progress-bar" } else { "--silent" });
    let status = command.stdin(Stdio::null()).stdout(Stdio::null()).status()?;
    if !status.success() {
        return Err("the download failed".into());
    }
    Ok(())
}

/// Removal on uninstall: the image and anything else Oblivion left there.
pub(super) fn files(root: &Path) -> Result<Option<(PathBuf, Vec<PathBuf>)>> {
    let directory = directory(root);
    if !directory.try_exists()? {
        return Ok(None);
    }
    super::private_directory(&directory)?;
    let mut files = Vec::new();
    for (index, entry) in fs::read_dir(&directory)?.enumerate() {
        if index >= 64 {
            return Err("client_cleanup_inventory_limit".into());
        }
        files.push(entry?.path());
    }
    Ok(Some((directory, files)))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture() -> Fixture {
        let path = PathBuf::from("/tmp").join(format!("oblivion-clients-{}", super::super::random_id().unwrap()));
        super::super::private_directory(&path).unwrap();
        Fixture(path.canonicalize().unwrap())
    }

    /// A lock that pins a small synthetic archive instead of Claude Code.
    fn lock(archive: &[u8]) -> String {
        let mut lock: Value = serde_json::from_str(LOCK).unwrap();
        let integrity = format!("sha512-{}", base64::engine::general_purpose::STANDARD.encode(Sha512::digest(archive)));
        for source in lock["agents"]["claude"]["architectures"].as_object_mut().unwrap().values_mut() {
            source["integrity"] = json!(integrity);
        }
        lock.to_string()
    }

    fn serve(archive: Vec<u8>) -> impl Fn(&str, &Path) -> Result<()> {
        move |url, output| {
            assert!(url.starts_with("https://registry.npmjs.org/@anthropic-ai/claude-code-linux-"));
            fs::write(output, &archive)?;
            Ok(())
        }
    }

    #[test]
    fn the_image_holds_the_pinned_archive_after_a_header_and_whole_sectors() {
        let root = fixture();
        let archive = b"synthetic client archive".repeat(1000);
        let lock = lock(&archive);
        assert!(ready_with(&root.0, &lock).is_none());
        assert!(ensure_with(&root.0, &lock, &serve(archive.clone())).unwrap());
        let path = ready_with(&root.0, &lock).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.len() as u64 % HEADER, 0);
        assert!(bytes.starts_with(MAGIC));
        assert_eq!(&bytes[HEADER as usize..HEADER as usize + archive.len()], archive.as_slice());
        assert!(bytes[HEADER as usize + archive.len()..].iter().all(|byte| *byte == 0));
        let line = &bytes[MAGIC.len()..bytes[MAGIC.len()..].iter().position(|byte| *byte == b'\n').unwrap() + MAGIC.len()];
        let header: Value = serde_json::from_slice(line).unwrap();
        assert_eq!(header["size"], json!(archive.len()));
        assert_eq!(header["agent"], "claude");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        // Present already: nothing is downloaded again.
        assert!(!ensure_with(&root.0, &lock, &|_, _| panic!("downloaded twice")).unwrap());
    }

    #[test]
    fn a_changed_or_failed_download_leaves_no_image() {
        let root = fixture();
        let archive = b"synthetic client archive".to_vec();
        let lock = lock(&archive);
        let error = ensure_with(&root.0, &lock, &serve(b"changed archive".to_vec())).unwrap_err();
        assert!(error.to_string().contains("differs from the pinned package"));
        assert!(ensure_with(&root.0, &lock, &|_, _| Err("offline".into())).is_err());
        assert_eq!(fs::read_dir(directory(&root.0)).unwrap().count(), 0);
        assert!(ready_with(&root.0, &lock).is_none());
    }

    #[test]
    fn another_version_is_replaced_and_a_damaged_image_is_not_used() {
        let root = fixture();
        let archive = b"synthetic client archive".to_vec();
        let lock = lock(&archive);
        let clients = directory(&root.0);
        super::super::private_directory(&clients).unwrap();
        fs::write(clients.join("claude-0.0.1-linux-arm64.img"), vec![0; 4096]).unwrap();
        fs::write(clients.join(".download-old"), b"partial").unwrap();
        ensure_with(&root.0, &lock, &serve(archive.clone())).unwrap();
        let names: Vec<_> = fs::read_dir(&clients).unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
        assert_eq!(names, [Pinned::read(&lock).unwrap().file_name()]);
        let path = ready_with(&root.0, &lock).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        bytes[MAGIC.len() + 2] = b'X';
        fs::write(&path, &bytes).unwrap();
        assert!(ready_with(&root.0, &lock).is_none());
        // A damaged image is replaced on the next installation.
        assert!(ensure_with(&root.0, &lock, &serve(archive)).unwrap());
        assert!(ready_with(&root.0, &lock).is_some());
    }

    #[test]
    fn the_built_in_lock_pins_claude_code_from_npm() {
        let pinned = Pinned::read(LOCK).unwrap();
        assert_eq!(pinned.name, "Claude Code");
        assert!(pinned.url.starts_with("https://registry.npmjs.org/@anthropic-ai/claude-code-linux-"));
        assert!(pinned.file_name().starts_with("claude-"));
    }
}
