//! Claude Code, which Oblivion may not ship, fetched once at installation as on
//! a Mac or Linux. The unelevated setup command downloads the pinned npm package
//! with the system curl into a private folder named after the staged bundle, so
//! the elevated helper finds it without a change to the setup protocol. The
//! helper checks the SHA-512 against the lock built into it and writes
//! boot\clients.vhd, which only Administrators and SYSTEM can change. The
//! runtime attaches that image read-only at SCSI LUN 2 and each Safe checks the
//! SHA-512 again. oblivion_bundle::clients owns the image layout.
use crate::config::CLIENTS;
use crate::files::{Asset, Directory};
use crate::security::Identity;
use crate::{Error, Result};
use oblivion_bundle::clients::{self, Pinned};
use sha2::{Digest, Sha512};
use std::io::{IsTerminal, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const ARCHIVE: &str = "claude-code.tgz";

/// The downloaded archive and its folder. Dropping this removes both.
pub(crate) struct Download {
    directory: Option<Directory>,
    archive: Option<Asset>,
    owner: Identity,
}

impl Download {
    pub(crate) fn archive(&self) -> Option<&Asset> {
        self.archive.as_ref()
    }
}

impl Drop for Download {
    fn drop(&mut self) {
        if let Some(archive) = self.archive.take() {
            let _ = archive
                .removal(&self.owner)
                .and_then(|removal| removal.remove());
        }
        if let Some(directory) = self.directory.take() {
            let _ = directory.remove(&self.owner);
        }
    }
}

/// Download the pinned client beside `staging` for the setup helper. Never
/// fatal: without it, a Safe downloads Claude Code through its own network.
pub(crate) fn download(staging: &str, owner: &Identity, stop: &AtomicBool) -> Option<Download> {
    let pinned = pinned().ok()?;
    eprintln!("{}", pinned.notice());
    let mut download = Download {
        directory: None,
        archive: None,
        owner: owner.clone(),
    };
    match fetch(&pinned, &mut download, staging, stop) {
        Ok(()) => Some(download),
        Err(error) => {
            // The same reasons as on a Mac and on Linux.
            let reason = match error.0 {
                "client_download_size" => "Claude Code download has an unexpected size",
                "client_download_changed" => "Claude Code download differs from the pinned package",
                "setup_cancelled" => "the download was cancelled",
                "client_download_failed" => "the download failed",
                _ => "it could not be saved",
            };
            eprintln!("{}", clients::failure(reason, clients::RETRY));
            None
        }
    }
}

fn fetch(pinned: &Pinned, download: &mut Download, staging: &str, stop: &AtomicBool) -> Result<()> {
    let owner = download.owner.clone();
    let directory = download.directory.insert(Directory::create_setup(
        &format!("{staging}.clients"),
        &owner,
    )?);
    let archive = download
        .archive
        .insert(directory.create_file(ARCHIVE, &owner)?);
    let system = system_directory()?;
    // -q ignores curlrc files. No redirect is followed; the SHA-512 decides.
    let mut child = Command::new(system.join("curl.exe"))
        .args([
            "-q",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--fail",
            "--show-error",
        ])
        .args([
            "--max-filesize",
            &clients::LIMIT.to_string(),
            "--max-time",
            "1800",
        ])
        .args(["--output", "-", &pinned.url])
        .arg(if std::io::stderr().is_terminal() {
            "--progress-bar"
        } else {
            "--silent"
        })
        .current_dir(&system)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|_| Error("client_download_failed"))?;
    let mut output = child.stdout.take().ok_or(Error("client_download_failed"))?;
    let mut digest = Sha512::new();
    let mut size = 0u64;
    let mut buffer = vec![0; 1 << 16];
    let copied = loop {
        if stop.load(Ordering::Acquire) {
            break Err(Error("setup_cancelled"));
        }
        let read = match output.read(&mut buffer) {
            Ok(0) => break Ok(()),
            Ok(read) => read,
            Err(_) => break Err(Error("client_download_failed")),
        };
        size += read as u64;
        if size > clients::LIMIT {
            break Err(Error("client_download_size"));
        }
        digest.update(&buffer[..read]);
        if archive.writer().write_all(&buffer[..read]).is_err() {
            break Err(Error("client_download_unsaved"));
        }
    };
    if copied.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    copied?;
    if !status.is_ok_and(|status| status.success()) {
        return Err(Error("client_download_failed"));
    }
    if size == 0 {
        return Err(Error("client_download_size"));
    }
    if !pinned.matches(&digest.finalize()) {
        return Err(Error("client_download_changed"));
    }
    archive.finish()?;
    // The helper may run as another administrator after UAC asks for one.
    archive.software_for(&owner, &Identity::administrators()?)?;
    directory.software_for(&owner, &Identity::administrators()?)
}

/// The archive that `owner` downloaded beside `staging`, if any. Only a folder
/// the same user created qualifies, and import checks the SHA-512 again.
pub(crate) fn downloaded(staging: &str, owner: &Identity) -> Option<Asset> {
    let path = format!("{staging}.clients");
    std::fs::symlink_metadata(&path).ok()?;
    let (directory, creator) = Directory::setup_owner(&path).ok()?;
    if creator.sid() != owner.sid() {
        return None;
    }
    directory.asset(ARCHIVE, owner, false).ok()
}

/// Write boot\clients.vhd from the downloaded archive: the same bytes a Mac
/// gives its guest, zeros to a whole MiB, then the fixed VHD footer. The new
/// image replaces the old one only once it is complete and verified.
pub(crate) fn import(boot: &Directory, archive: &Asset, identity: &Identity) -> Result<()> {
    let pinned = pinned()?;
    let size = archive.bytes();
    if size == 0 || size > clients::LIMIT {
        return Err(Error("client_download_size"));
    }
    remove_pending(boot, identity)?;
    let mut pending = boot.create_file(&format!("clients-{}.pending", random_id()?), identity)?;
    let written = (|| {
        let output = pending.writer();
        let mut input = archive.reader()?;
        output
            .write_all(&pinned.header(size).map_err(Error)?)
            .map_err(|_| Error("client_image_write_failed"))?;
        let mut digest = Sha512::new();
        let mut copied = 0u64;
        let mut buffer = vec![0; 1 << 16];
        loop {
            let read = input
                .read(&mut buffer)
                .map_err(|_| Error("client_download_unavailable"))?;
            if read == 0 {
                break;
            }
            copied += read as u64;
            if copied > size {
                return Err(Error("client_download_size"));
            }
            digest.update(&buffer[..read]);
            output
                .write_all(&buffer[..read])
                .map_err(|_| Error("client_image_write_failed"))?;
        }
        let digest = digest.finalize();
        if copied != size || !pinned.matches(&digest) {
            return Err(Error("client_download_changed"));
        }
        let image = clients::vhd_image(size);
        let mut zeros = image - clients::HEADER - size;
        buffer.fill(0);
        while zeros > 0 {
            let chunk = zeros.min(buffer.len() as u64) as usize;
            output
                .write_all(&buffer[..chunk])
                .map_err(|_| Error("client_image_write_failed"))?;
            zeros -= chunk as u64;
        }
        output
            .write_all(&clients::vhd_footer(image, clients::vhd_unique(&digest)))
            .map_err(|_| Error("client_image_write_failed"))?;
        pending.finish()
    })();
    if let Err(error) = written {
        let _ = pending
            .removal(identity)
            .and_then(|removal| removal.remove());
        return Err(error);
    }
    boot.sync()?;
    if present(boot, CLIENTS)? {
        pending.replace(boot.asset(CLIENTS, identity, true)?, identity)?;
    } else {
        pending.move_to(boot, CLIENTS, identity)?;
    }
    boot.sync()
}

/// Uninstall and Atomic removal: the image and any interrupted import. They are
/// software, not Safe data. Returns how many were removed; the caller counts
/// any file left in the folder.
pub(crate) fn remove(boot: &Directory, identity: &Identity) -> Result<usize> {
    let mut removed = 0;
    for name in boot.names(256)? {
        if (name == CLIENTS || pending_name(&name))
            && boot
                .asset(&name, identity, true)
                .and_then(|asset| asset.removal(identity))
                .and_then(|removal| removal.remove())
                .is_ok()
        {
            removed += 1;
        }
    }
    Ok(removed)
}

fn remove_pending(boot: &Directory, identity: &Identity) -> Result<()> {
    for name in boot.names(256)? {
        if pending_name(&name) {
            boot.asset(&name, identity, true)?
                .removal(identity)?
                .remove()?;
        }
    }
    Ok(())
}

fn pending_name(name: &str) -> bool {
    name.strip_prefix("clients-")
        .and_then(|name| name.strip_suffix(".pending"))
        .is_some_and(oblivion_wire::control::valid_id)
}

fn present(directory: &Directory, name: &str) -> Result<bool> {
    match std::fs::symlink_metadata(format!(r"{}\{name}", directory.path())) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error("runtime_software_unavailable")),
    }
}

fn pinned() -> Result<Pinned> {
    let architecture = clients::architecture().ok_or(Error("unsupported_client_architecture"))?;
    Pinned::read(clients::LOCK, architecture).map_err(Error)
}

fn random_id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| Error("runtime_entropy_unavailable"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// %SystemRoot%\System32 from Windows itself, never a PATH lookup.
fn system_directory() -> Result<PathBuf> {
    let mut directory = vec![0u16; 32768];
    let length =
        unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) } as usize;
    if length == 0 || length >= directory.len() {
        return Err(Error("windows_system_directory_unavailable"));
    }
    String::from_utf16(&directory[..length])
        .map(PathBuf::from)
        .map_err(|_| Error("windows_system_directory_unavailable"))
}
