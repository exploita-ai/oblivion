//! First-use clients that Oblivion may not ship, such as Claude Code.
//!
//! The desktop installer downloads each pinned package from its official
//! registry, checks its SHA-512 against the lock built into this program and
//! keeps one read-only disk image beside the runtime. The runtime gives that
//! disk to every Safe that runs agents, and the Safe installs the client from
//! it the first time it is used. A Safe checks the SHA-512 again against its
//! own image lock. See script/oblivion/install-agents.py for the guest side and
//! oblivion_bundle::clients for the image layout shared with Windows.
use crate::control::Result;
use oblivion_bundle::clients::{HEADER, LIMIT, LOCK, Pinned, failure, integrity};
use sha2::{Digest, Sha512};
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(super) use oblivion_bundle::clients::{RETRY, SERIAL};

fn pinned(lock: &str) -> Result<Pinned> {
    let architecture =
        oblivion_bundle::clients::architecture().ok_or("unsupported_client_architecture")?;
    Ok(Pinned::read(lock, architecture)?)
}

fn directory(root: &Path) -> PathBuf {
    root.join("clients")
}

/// The disk image for the runtime, when it holds this build's pinned client.
pub(super) fn ready(root: &Path) -> Option<PathBuf> {
    ready_with(root, LOCK)
}

fn ready_with(root: &Path, lock: &str) -> Option<PathBuf> {
    let pinned = pinned(lock).ok()?;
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
    let size = pinned.archive_size(&header)?;
    (HEADER + size <= info.len()).then_some(path)
}

/// Download the pinned client unless the runtime already has it. This is never
/// fatal: without the image, a Safe downloads the client through its own network.
/// `retry` tells how to download it again on this kind of installation.
pub(super) fn ensure(root: &Path, retry: &str) {
    if let Err(error) = ensure_with(root, LOCK, &download) {
        eprintln!("{}", failure(&error.to_string(), retry));
    }
}

fn ensure_with(root: &Path, lock: &str, fetch: &dyn Fn(&str, &Path) -> Result<()>) -> Result<bool> {
    let pinned = pinned(lock)?;
    let directory = directory(root);
    super::private_directory(&directory)?;
    let downloaded = if ready_with(root, lock).is_some() {
        false
    } else {
        eprintln!("{}", pinned.notice());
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
    if integrity(&digest.finalize()) != pinned.integrity {
        return Err("Claude Code download differs from the pinned package".into());
    }
    let header = pinned.header(size)?;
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

/// macOS includes curl, and the Linux package depends on it; the scripts that
/// install Oblivion use it too.
fn download(url: &str, output: &Path) -> Result<()> {
    let mut command = Command::new("/usr/bin/curl");
    // -q ignores ~/.curlrc. No redirect is followed; the SHA-512 decides.
    command.args(["-q", "--proto", "=https", "--tlsv1.2", "--fail", "--show-error"]);
    // The Debian package tries at every start: a silent network must not hold it.
    command.args(["--connect-timeout", "15"]);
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
    use base64::Engine;
    use oblivion_bundle::clients::MAGIC;
    use serde_json::{Value, json};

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

    /// A lock that pins a small synthetic archive instead of Claude Code. Its
    /// integrity comes from the base64 crate, which also checks the encoder.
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
        assert_eq!(names, [pinned(&lock).unwrap().file_name()]);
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
        let pinned = pinned(LOCK).unwrap();
        assert_eq!(pinned.name, "Claude Code");
        assert!(pinned.url.starts_with("https://registry.npmjs.org/@anthropic-ai/claude-code-linux-"));
        assert!(pinned.file_name().starts_with("claude-"));
    }
}
