//! Native runtime state contains public boot assets and an encrypted data disk.
#[cfg(target_os = "linux")]
#[path = "live_runtime.rs"]
mod live;
#[path = "native_identity.rs"]
mod identity;
#[path = "native_lifecycle.rs"]
mod lifecycle;
#[path = "native_clients.rs"]
mod clients;
#[path = "native_progress.rs"]
mod progress;
use crate::control::Result;
use crate::desktop_bundle::{self, Binding, Bundle};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn directory() -> Result<PathBuf> {
    #[cfg(target_os = "linux")]
    if mode()? == Mode::Live { return Ok(PathBuf::from("/run/oblivion-live/user/runtime")); }
    if let Some(path) = std::env::var_os("OBLIVION_RUNTIME_DIRECTORY") {
        return Ok(PathBuf::from(path));
    }
    #[cfg(target_os = "macos")]
    {
        let (current, earlier) = mac_directories()?;
        // An installation stays where it was made until its next start moves it.
        if fs::symlink_metadata(&current).is_err() && fs::symlink_metadata(&earlier).is_ok() {
            return Ok(earlier);
        }
        return Ok(current);
    }
    #[cfg(target_os = "linux")]
    {
        let root = match std::env::var_os("XDG_DATA_HOME") {
            Some(root) => PathBuf::from(root),
            None => PathBuf::from(std::env::var_os("HOME").ok_or("home_unavailable")?)
                .join(".local/share"),
        };
        Ok(root.join("oblivion"))
    }
}
/// Spotlight indexed the runtime folder, storage.raw included. It skips a
/// folder whose name ends in .noindex, with everything inside it.
#[cfg(target_os = "macos")]
fn mac_directories() -> Result<(PathBuf, PathBuf)> {
    let support = PathBuf::from(std::env::var_os("HOME").ok_or("home_unavailable")?)
        .join("Library/Application Support");
    Ok((support.join("Oblivion.noindex"), support.join("Oblivion")))
}

fn socket_directory() -> Result<PathBuf> {
    use std::hash::{Hash, Hasher};
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    // Sockets stay where they were when a Mac runtime folder is renamed.
    #[cfg(target_os = "macos")]
    let named = match std::env::var_os("OBLIVION_RUNTIME_DIRECTORY") {
        Some(_) => directory()?,
        None => mac_directories()?.1,
    };
    #[cfg(not(target_os = "macos"))]
    let named = directory()?;
    named.hash(&mut hash);
    let name = format!(
        "oblivion-{}-{:016x}",
        unsafe { libc::getuid() },
        hash.finish()
    );
    #[cfg(target_os = "linux")]
    if let Some(root) = std::env::var_os("XDG_RUNTIME_DIR") {
        let root = PathBuf::from(root);
        let info = fs::symlink_metadata(&root)?;
        if !root.is_absolute()
            || !info.is_dir()
            || info.uid() != unsafe { libc::getuid() }
            || info.mode() & 0o077 != 0
        {
            return Err("unsafe_xdg_runtime_directory".into());
        }
        return Ok(root.join(name));
    }
    Ok(PathBuf::from("/tmp").join(name))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Desktop,
    Live,
}

pub fn mode() -> Result<Mode> {
    #[cfg(target_os = "linux")]
    {
        let path = Path::new("/etc/oblivion/installation.json");
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Mode::Desktop),
            Err(_) => return Err("installation_profile_unavailable".into()),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.nlink() != 1
        {
            return Err("unsafe_installation_profile".into());
        }
        let mut bytes = Vec::new();
        file.take(1025).read_to_end(&mut bytes)?;
        return installation(&bytes);
    }
    #[cfg(target_os = "macos")]
    Ok(Mode::Desktop)
}

#[cfg(any(target_os = "linux", test))]
fn installation(bytes: &[u8]) -> Result<Mode> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Profile {
        version: u8,
        mode: String,
    }
    if bytes.len() > 1024 {
        return Err("invalid_installation_profile".into());
    }
    let profile: Profile = serde_json::from_slice(bytes)?;
    if profile.version != 1 || profile.mode != "live-launcher" {
        return Err("invalid_installation_profile".into());
    }
    Ok(Mode::Live)
}

fn backend() -> &'static str {
    #[cfg(target_os = "macos")]
    return "apple-vz";
    #[cfg(target_os = "linux")]
    "qemu-kvm"
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Disk {
    path: PathBuf,
    read_only: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    version: u8,
    backend: String,
    bundle: Binding,
    runtime_id: String,
    kernel: PathBuf,
    initrd: PathBuf,
    command_line: String,
    disks: [Disk; 2],
    cpu_count: u8,
    memory_mi_b: u64,
    control_socket: PathBuf,
    control_port: u32,
    network: bool,
    serial_stdio: bool,
    #[serde(rename = "guestCID", default, skip_serializing_if = "Option::is_none")]
    guest_cid: Option<u32>,
}

impl Settings {
    fn read(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::getuid() }
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err("unsafe_runtime_configuration".into());
        }
        let mut bytes = Vec::new();
        file.take(65537).read_to_end(&mut bytes)?;
        if bytes.len() > 65536 {
            return Err("invalid_runtime_configuration".into());
        }
        let value: Self = serde_json::from_slice(&bytes)?;
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<()> {
        self.bundle.validate()?;
        let parameters: Vec<_> = self.command_line.split_whitespace().collect();
        let platform = format!("oblivion.runtime-backend={}", backend());
        let identity = format!("oblivion.runtime-id={}", self.runtime_id);
        if self.version != 1
            || self.backend != backend()
            || self.runtime_id.len() != 32
            || !self
                .runtime_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !self.kernel.is_absolute()
            || !self.initrd.is_absolute()
            || self.disks.iter().any(|disk| !disk.path.is_absolute())
            || !self.disks[0].read_only
            || self.disks[1].read_only
            || !(1..=32).contains(&self.cpu_count)
            || !(1024..=131072).contains(&self.memory_mi_b)
            || self.control_port != 4050
            || !self.control_socket.is_absolute()
            || self.control_socket.as_os_str().len() > 98
            || self.command_line.len() > 4096
            || self.command_line.contains('\0')
            || !parameters.contains(&"oblivion.runtime=1")
            || !parameters.contains(&"console=hvc0")
            || !parameters.contains(&platform.as_str())
            || !parameters.contains(&identity.as_str())
            || parameters
                .iter()
                .filter(|arg| arg.starts_with("oblivion.runtime-backend="))
                .count()
                != 1
            || parameters
                .iter()
                .filter(|arg| arg.starts_with("oblivion.runtime-id="))
                .count()
                != 1
            || (backend() == "qemu-kvm"
                && !self
                    .guest_cid
                    .is_some_and(|cid| (3..u32::MAX).contains(&cid)))
            || (backend() == "apple-vz" && self.guest_cid.is_some())
        {
            return Err("invalid_runtime_configuration".into());
        }
        Ok(())
    }
}

fn preflight() -> Result<()> {
    preflight_with(&helper()?)
}

fn preflight_with(helper: &Path) -> Result<()> {
    let capabilities = Command::new(helper).arg("capabilities").output()?;
    let value: serde_json::Value = serde_json::from_slice(&capabilities.stdout)?;
    #[cfg(target_os = "linux")]
    let value = if capabilities.status.success()
        && value["version"] == 1
        && value["backend"] == backend()
        && value["supported"] != true
        && helper == Path::new(desktop_bundle::PACKAGE_ROOT).join("bin/oblivion-vm")
        && crate::linux_access::prepare(value["reason"].as_str().unwrap_or_default())?
    {
        reprobe_capabilities(helper)?
    } else {
        value
    };
    if !capabilities.status.success()
        || value["version"] != 1
        || value["backend"] != backend()
        || value["supported"] != true
    {
        #[cfg(target_os = "linux")]
        if let Some(message) =
            crate::linux_access::diagnostic(value["reason"].as_str().unwrap_or_default())
        {
            return Err(message.into());
        }
        return Err(if backend() == "qemu-kvm" {
            match value["reason"].as_str() {
                Some("qemu_system_required") => "QEMU for this architecture is missing. Install qemu-system-x86 on amd64 or qemu-system-arm on arm64. The installer changes no system packages.",
                Some("qemu_nested_version_required") => "ARM64 nested virtualization requires QEMU 10.1 or newer. No VM was started; the installer changes no system packages.",
                Some("usable_kvm_required") => "No usable KVM access for this account. Have the administrator check hardware virtualization and /dev/kvm permissions; no VM was started.",
                Some("nested_virtualization_unavailable") => "KVM does not expose usable nested VMX/SVM or ARM EL2. This host is not ready for the desktop runtime; no software-emulation fallback is used.",
                Some("vhost_vsock_unavailable") => "The account lacks usable vhost-vsock access. Have the administrator check /dev/vhost-vsock and AF_VSOCK support; the installer changes no modules or permissions.",
                _ => "Linux runtime requires x86_64/arm64, usable nested KVM, vhost-vsock and QEMU. Run oblivion-vm capabilities.",
            }
        } else { "This Mac does not advertise the nested virtual machines required by Oblivion. Run oblivion-vm capabilities; hardware acceptance remains separate." }.into());
    }
    // Installation and the first start both check; say it once, also when
    // the packaged command hands over to the release it installed (L-402).
    #[cfg(target_os = "linux")]
    if let Some(warning) = memory_warning(&value["memory"]) {
        if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed)
            && std::env::var_os(MEMORY_WARNED).is_none()
        {
            eprintln!("{warning}");
        }
    }
    Ok(())
}

/// Set for the release a packaged command hands over to, once that command
/// has shown the swap warning.
#[cfg(target_os = "linux")]
pub const MEMORY_WARNED: &str = "OBLIVION_MEMORY_WARNED";
#[cfg(target_os = "linux")]
static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this process has shown the swap warning.
#[cfg(target_os = "linux")]
pub fn memory_warned() -> bool {
    WARNED.load(std::sync::atomic::Ordering::Relaxed)
}

/// A plain warning when the controller's memory, with the keys of open Safes,
/// can reach a disk that is not encrypted. The Linux helper reports whether it
/// locks guest RAM and where the host swaps.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn memory_warning(memory: &serde_json::Value) -> Option<&'static str> {
    let locked = memory["locked"] == true;
    match memory["swap"].as_str()? {
        "unencrypted" if locked => Some(
            "Warning: this computer swaps to a disk that is not encrypted. Oblivion locks its memory, but hibernation still writes all memory there. Do not hibernate while Oblivion runs, or turn on encrypted swap.",
        ),
        "unencrypted" => Some(
            "Warning: this computer swaps to a disk that is not encrypted. Oblivion's memory, with the keys of open Safes, can be written there and stay after you lock. Turn on encrypted swap or zram, or let Oblivion lock its memory. See docs/DESKTOP.md.",
        ),
        "unknown" if !locked => Some(
            "Warning: Oblivion cannot tell whether this computer's swap is encrypted. If it is not, Oblivion's memory, with the keys of open Safes, can be written there. See docs/DESKTOP.md.",
        ),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn reprobe_capabilities(helper: &Path) -> Result<serde_json::Value> {
    use std::process::Stdio;

    let mut child = Command::new(helper)
        .arg("capabilities")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = (|| -> Result<_> {
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err("runtime_capability_reprobe_failed".into());
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err("runtime_capability_reprobe_timeout".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let output = child
            .stdout
            .take()
            .ok_or("runtime_capability_reprobe_failed")?;
        if unsafe { libc::fcntl(output.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err("runtime_capability_reprobe_failed".into());
        }
        let mut bytes = Vec::new();
        output.take(4097).read_to_end(&mut bytes)?;
        if bytes.len() > 4096 {
            return Err("runtime_capability_reprobe_failed".into());
        }
        Ok(serde_json::from_slice(&bytes)?)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn copy_boot(bundle: &Bundle, assets: &Path) -> Result<()> {
    for (source, target) in [
        (&bundle.runtime().image, "controller.iso"),
        (&bundle.runtime().kernel, "kernel"),
        (&bundle.runtime().initrd, "initrd"),
    ] {
        let expected = bundle.file(source)?;
        let mut input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(bundle.root.join(source))?;
        let target = assets.join(target);
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&target)?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        if output.metadata()?.len() != expected.bytes
            || desktop_bundle::digest(&target)? != expected.sha256
        {
            return Err("desktop_bundle_changed_during_install".into());
        }
    }
    fs::File::open(assets)?.sync_all()?;
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BootRecord {
    version: u8,
    runtime_id: String,
    bundle: Binding,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Uninstalled {
    version: u8,
    runtime_id: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AtomicIntent {
    version: u8,
    settings: Settings,
    entry: String,
    releases: BTreeSet<String>,
    disk_device: u64,
    disk_inode: u64,
    launcher_sha256: String,
    data_committed: bool,
}

fn atomic_intent(root: &Path) -> Result<Option<AtomicIntent>> {
    let Some(intent) = read_record::<AtomicIntent>(&root.join("atomic.json"))? else { return Ok(None) };
    intent.settings.validate()?;
    if intent.version != 1 || !hex(&intent.entry, 64) || !hex(&intent.launcher_sha256, 64)
        || !intent.releases.contains(&intent.entry) || intent.releases.len() > 256
        || intent.releases.iter().any(|id| !hex(id, 64))
    {
        return Err("invalid_atomic_intent".into());
    }
    Ok(Some(intent))
}

// If the final executable was unlinked before the receipt was cleared, the
// matching installer can finish by removing only verified empty directories.
fn finish_atomic_tail(root: &Path, desktop: &DesktopPaths, bundle: &str) -> Result<()> {
    let Some(intent) = atomic_intent(root)? else { return Ok(()) };
    if !intent.data_committed || bundle != intent.entry {
        return Err("Complete the pending Atomic removal before installing Oblivion".into());
    }
    let installation = private_lock(&root.join("installation.lock"))?;
    if !try_lock(&installation)? { return Err("runtime_installation_busy".into()); }
    for path in [
        intent.settings.disks[1].path.clone(), root.join("runtime.json"), root.join("uninstalled.json"),
        root.join("vm.json"), desktop.prefix.join("installation.json"), desktop.entry.clone(),
    ] {
        if !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound) {
            return Err("Complete the pending Atomic removal before installing Oblivion".into());
        }
    }
    let releases = desktop.releases();
    private_directory(&releases)?;
    let release = releases.join(intent.entry);
    for entry in fs::read_dir(&releases)? {
        if entry?.path() != release {
            return Err("Complete the pending Atomic removal before installing Oblivion".into());
        }
    }
    if fs::symlink_metadata(&release).is_ok() {
        verify_release_directory(&release)?;
        let bin = release.join("bin");
        let manifest = release.join("bundle.json");
        let manifest = if fs::symlink_metadata(&manifest).is_ok() {
            Bundle::stored_for_removal(&release, bundle, desktop.platform)?;
            Some(Removal::file(manifest)?)
        } else { None };
        for entry in fs::read_dir(&release)? {
            let path = entry?.path();
            if path != bin && !manifest.as_ref().is_some_and(|manifest| manifest.path == path) {
                return Err("Complete the pending Atomic removal before installing Oblivion".into());
            }
        }
        if fs::symlink_metadata(&bin).is_ok() {
            verify_release_directory(&bin)?;
            fs::remove_dir(bin)?;
        }
        if let Some(manifest) = manifest { manifest.remove()?; }
        fs::remove_dir(release)?;
        fs::File::open(releases)?.sync_all()?;
    }
    Removal::file(root.join("atomic.json"))?.remove()?;
    fs::File::open(root)?.sync_all()?;
    Ok(())
}

fn verify_release_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.uid() != unsafe { libc::getuid() } || metadata.mode() & 0o022 != 0 {
        return Err("unsafe_desktop_release_directory".into());
    }
    Ok(())
}

fn read_record<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != unsafe { libc::getuid() }
        || info.mode() & 0o077 != 0
        || info.nlink() != 1
    {
        return Err("unsafe_runtime_record".into());
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("runtime_record_limit".into());
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn uninstalled(root: &Path, settings: &Settings) -> Result<bool> {
    let Some(record) = read_record::<Uninstalled>(&root.join("uninstalled.json"))? else {
        return Ok(false);
    };
    if record.version != 1 || record.runtime_id != settings.runtime_id {
        return Err("invalid_runtime_uninstall_record".into());
    }
    Ok(true)
}

fn clear_uninstalled(root: &Path, settings: &Settings) -> Result<()> {
    if uninstalled(root, settings)? {
        fs::remove_file(root.join("uninstalled.json"))?;
        fs::File::open(root)?.sync_all()?;
    }
    Ok(())
}

fn verify_boot(settings: &Settings) -> Result<()> {
    for (path, expected) in [&settings.disks[0].path, &settings.kernel, &settings.initrd]
        .into_iter()
        .zip(&settings.bundle.boot)
    {
        let info = fs::symlink_metadata(path)?;
        let live_asset = cfg!(target_os = "linux") && mode()? == Mode::Live && info.uid() == 0 && info.mode() & 0o022 == 0;
        if !info.is_file()
            || (!live_asset && (info.uid() != unsafe { libc::getuid() } || info.mode() & 0o077 != 0))
            || info.nlink() != 1
            || info.len() != expected.bytes
            || desktop_bundle::digest(path)? != expected.sha256
        {
            return Err("installed_runtime_integrity_failed".into());
        }
    }
    Ok(())
}

fn random_id() -> Result<String> {
    let mut identity = [0; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut identity)?;
    Ok(identity.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn guest_cid() -> Result<Option<u32>> {
    if backend() == "apple-vz" {
        return Ok(None);
    }
    loop {
        let mut bytes = [0; 4];
        fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        let cid = u32::from_ne_bytes(bytes);
        if (3..u32::MAX).contains(&cid) {
            return Ok(Some(cid));
        }
    }
}
fn private_directory(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err("absolute_runtime_directory_required".into());
    }
    if !path.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::getuid() } || meta.mode() & 0o077 != 0 {
        return Err("unsafe_runtime_directory".into());
    }
    Ok(())
}
fn helper() -> Result<PathBuf> {
    let path = desktop_bundle::launcher_path()?
        .parent()
        .ok_or("executable_directory_missing")?
        .join("oblivion-vm");
    if !path.is_file() {
        return Err("Install the oblivion-vm helper beside oblivion".into());
    }
    Ok(path)
}

fn require_desktop() -> Result<()> {
    if mode()? == Mode::Live {
        return Err("The Live image manages its immutable runtime. Desktop installation commands are unavailable.".into());
    }
    #[cfg(target_os = "linux")]
    if desktop_bundle::packaged_entry()?
        && unsafe { libc::geteuid() == 0 || libc::geteuid() != libc::getuid() }
    {
        return Err("Run Oblivion as your regular user".into());
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    version: u8,
    previous: Option<String>,
    settings: Settings,
}

fn pending(root: &Path) -> Result<Option<Pending>> {
    let path = root.join("update.pending.json");
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != unsafe { libc::getuid() }
        || info.mode() & 0o077 != 0
        || info.nlink() != 1
    {
        return Err("unsafe_runtime_update_journal".into());
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("runtime_update_journal_limit".into());
    }
    let value: Pending = serde_json::from_slice(&bytes)?;
    if value.version != 1 {
        return Err("invalid_runtime_update_journal".into());
    }
    value.settings.validate()?;
    Ok(Some(value))
}

fn commit_pending(root: &Path, bundle: &Bundle) -> Result<bool> {
    let Some(pending) = pending(root)? else {
        return Ok(false);
    };
    if serde_json::to_value(&pending.settings.bundle)? != serde_json::to_value(bundle.binding()?)? {
        return Err(
            "An interrupted update needs its matching desktop bundle; rerun that installer".into(),
        );
    }
    let current = installed_settings(root)?;
    if let Some(current) = &current {
        if current.bundle.bundle_id != pending.settings.bundle.bundle_id
            && Some(&current.bundle.bundle_id) != pending.previous.as_ref()
        {
            return Err("runtime_update_base_changed".into());
        }
        if current.runtime_id != pending.settings.runtime_id
            || current.disks[1].path != pending.settings.disks[1].path
            || current.control_socket != pending.settings.control_socket
            || current.guest_cid != pending.settings.guest_cid
        {
            return Err("runtime_update_identity_changed".into());
        }
    } else if pending.previous.is_some() {
        return Err("runtime_update_base_missing".into());
    }
    verify_boot(&pending.settings)?;
    write_settings(root, &pending.settings)?;
    // Publication of the desktop entry happens after this transaction. The
    // matching binary clears the journal on first launch; an interrupted
    // activation is resumed explicitly by rerunning its installer.
    Ok(true)
}

pub fn install(path: &Path) -> Result<()> {
    install_runtime(path, false, false)
}
/// Set on the new folder's command when an installed command hands it an
/// update, so that a folder whose command is not of its own build stops.
const UPDATE_HANDOFF: &str = "OBLIVION_UPDATE_HANDOFF";

pub fn update(path: &Path) -> Result<()> {
    // The command and the runtime image it starts change together. Updating
    // only the image left the old command unable to start it ("Desktop binary
    // and runtime image differ"), so an update installs the whole bundle.
    require_desktop()?;
    let root = directory()?;
    if installed_settings(&root)?.is_none() && pending(&root)?.is_none() {
        return Err("Oblivion is not installed yet. Run install.sh from the new folder.".into());
    }
    // The installed command is older than the folder and reads only bundles
    // of its own build. It checks the new folder in full against that
    // folder's manifest, then the folder's own command installs it, as
    // install.sh does.
    let candidate = Bundle::candidate(path)?;
    if candidate.source() != desktop_bundle::source_id()? {
        use std::os::unix::process::CommandExt;
        if std::env::var_os(UPDATE_HANDOFF).is_some() {
            return Err("desktop_bundle_does_not_match_this_build".into());
        }
        return Err(Command::new(candidate.root.join("bin/oblivion"))
            .args(["runtime", "update"])
            .arg(&candidate.root)
            .env(UPDATE_HANDOFF, "1")
            .exec()
            .into());
    }
    install_desktop(path)?;
    println!("Oblivion updated. Encrypted data and runtime identity were preserved.");
    Ok(())
}
pub fn deploy(path: &Path) -> Result<()> {
    install_runtime(path, true, true)
}

fn install_runtime(path: &Path, updating: bool, deploy: bool) -> Result<()> {
    require_desktop()?;
    let bundle = Bundle::read(path)?;
    preflight_with(&bundle.root.join("bin/oblivion-vm"))?;
    let desktop = DesktopPaths::current()?;
    let _installation = desktop.lock_installation(Duration::ZERO)?;
    let root = directory()?;
    finish_atomic_tail(&root, &desktop, bundle.id())?;
    let desktop = if deploy
        && std::env::var_os("OBLIVION_RUNTIME_DIRECTORY").is_some()
        && desktop.can_ignore_entry_for_deploy(&root)?
    {
        DesktopPaths { manage_entry: false, ..desktop }
    } else {
        desktop
    };
    reserve_desktop(&root, &desktop)?;
    change_bundle(&root, &socket_directory()?, &bundle, updating, deploy)?;
    bind_desktop(&root, &desktop)?;
    clients::ensure(&root, clients::RETRY);
    if collect_locked(&root, &desktop, false).is_err() {
        eprintln!(
            "Installation completed; old software cleanup remains pending. Stop the runtime and run oblivion runtime gc."
        );
    }
    Ok(())
}

#[derive(Debug)]
struct RuntimeBusy;

impl std::fmt::Display for RuntimeBusy {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str("Oblivion is still running. Run oblivion runtime stop, then install the update again.")
    }
}

impl std::error::Error for RuntimeBusy {}

fn installed_settings(root: &Path) -> Result<Option<Settings>> {
    let path = root.join("runtime.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => Settings::read(&path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn stopped_locks(socket: &Path) -> Result<Option<(PrivateLock, PrivateLock)>> {
    let startup = private_lock(&sidecar(socket, ".startup.lock"))?;
    let running = private_lock(&sidecar(socket, ".lock"))?;
    if !try_lock(&startup)? || !try_lock(&running)? {
        return Ok(None);
    }
    Ok(Some((startup, running)))
}

fn change_bundle(
    root: &Path,
    sockets: &Path,
    bundle: &Bundle,
    updating: bool,
    deploy: bool,
) -> Result<()> {
    private_directory(root)?;
    let election = private_lock(&root.join("installation.lock"))?;
    if !try_lock(&election)? {
        return Err("runtime_installation_busy".into());
    }
    let config = root.join("runtime.json");
    if atomic_intent(root)?.is_some() {
        return Err("Complete the pending Atomic removal before installing Oblivion".into());
    }
    let previous = installed_settings(root)?;
    let transaction = pending(root)?;
    if previous.is_some() && !updating {
        return Err("Runtime is already installed; use runtime update BUNDLE".into());
    }
    if previous.is_none() && updating && !deploy && transaction.is_none() {
        return Err("Runtime is not installed".into());
    }
    if let Some(current) = &previous {
        // Installations made before the exclusion existed get it on update.
        protect_from_backup(&current.disks[1].path);
    }
    if previous.is_none() && fs::symlink_metadata(root.join("uninstalled.json")).is_ok() {
        return Err(
            "Preserved runtime metadata is missing; inspect the retained data before installing"
                .into(),
        );
    }
    let socket = previous
        .as_ref()
        .map(|value| value.control_socket.clone())
        .or_else(|| transaction.map(|value| value.settings.control_socket));
    let socket = match socket {
        Some(socket) => socket,
        None => {
            let default = sockets.join("runtime.sock");
            if sidecar(&default, ".startup.lock").try_exists()? {
                // A retired installation may still have callers holding its old paths.
                sockets.join(format!("runtime-{}.sock", &random_id()?[..12]))
            } else {
                default
            }
        }
    };
    private_directory(socket.parent().ok_or("invalid_runtime_socket")?)?;
    let _stopped = stopped_locks(&socket)?.ok_or(RuntimeBusy)?;
    if commit_pending(root, bundle)? {
        if let Some(current) = previous.as_ref() {
            clear_uninstalled(&root, current)?;
        }
        return Ok(());
    }
    if previous
        .as_ref()
        .is_some_and(|current| current.bundle.bundle_id == bundle.id())
        && !uninstalled(
            &root,
            previous.as_ref().ok_or("runtime_configuration_missing")?,
        )?
    {
        verify_boot(previous.as_ref().ok_or("runtime_configuration_missing")?)?;
        return Ok(());
    }
    let runtime_id = match &previous {
        Some(current) => current.runtime_id.clone(),
        None => random_id()?,
    };
    let assets = root.join(format!("boot-{}", random_id()?));
    fs::DirBuilder::new().mode(0o700).create(&assets)?;
    let result = (|| -> Result<()> {
        copy_boot(bundle, &assets)?;
        write_record(
            &assets,
            "boot.json",
            &BootRecord {
                version: 1,
                runtime_id: runtime_id.clone(),
                bundle: bundle.binding()?,
            },
        )?;
        let mut settings = if let Some(current) = &previous {
            current.clone()
        } else {
            let disk = assets.join("storage.raw");
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&disk)?;
            protect_from_backup(&disk);
            file.set_len(16 * 1024 * 1024 * 1024)?;
            file.write_all(format!("OBLIVION-RUNTIME-1\n{runtime_id}\n").as_bytes())?;
            file.sync_all()?;
            Settings {
                version: 1,
                backend: backend().into(),
                bundle: bundle.binding()?,
                command_line: format!(
                    "boot=live components console=hvc0 quiet loglevel=0 oblivion.runtime=1 oblivion.runtime-backend={} oblivion.runtime-id={runtime_id}",
                    backend()
                ),
                runtime_id,
                kernel: assets.join("kernel"),
                initrd: assets.join("initrd"),
                disks: [
                    Disk {
                        path: assets.join("controller.iso"),
                        read_only: true,
                    },
                    Disk {
                        path: disk,
                        read_only: false,
                    },
                ],
                cpu_count: 4,
                memory_mi_b: 6144,
                control_socket: socket,
                control_port: 4050,
                guest_cid: guest_cid()?,
                network: true,
                serial_stdio: false,
            }
        };
        settings.memory_mi_b = runtime_memory(physical_memory()?);
        settings.cpu_count = runtime_cpus(std::thread::available_parallelism()?.get());
        settings.kernel = assets.join("kernel");
        settings.initrd = assets.join("initrd");
        settings.disks[0].path = assets.join("controller.iso");
        settings.bundle = bundle.binding()?;
        settings.validate()?;
        let pending = Pending {
            version: 1,
            previous: previous
                .as_ref()
                .map(|current| current.bundle.bundle_id.clone()),
            settings,
        };
        write_record(&root, "update.pending.json", &pending)?;
        commit_pending(root, bundle)?;
        clear_uninstalled(&root, &pending.settings)?;
        Ok(())
    })();
    if result.is_err()
        && pending(&root)?.is_none()
        && !Settings::read(&config).is_ok_and(|current| current.kernel == assets.join("kernel"))
    {
        let _ = fs::remove_dir_all(assets);
    }
    result
}

/// Keep the encrypted Safe store out of Time Machine. An old copy of it and an
/// old password keep opening current Safe data (see docs/PASSWORDS.md). This is
/// the sticky exclusion `tmutil addexclusion` writes; it needs no root and stays
/// with the file. A failure is reported and never blocks Oblivion.
fn protect_from_backup(path: &Path) {
    if let Err(error) = exclude_from_backup(path) {
        eprintln!(
            "Oblivion could not keep {} out of Time Machine backups ({error}). Exclude it in System Settings > General > Time Machine > Options.",
            path.display()
        );
    }
}

#[cfg(target_os = "macos")]
const BACKUP_EXCLUSION: &[u8] = b"com.apple.metadata:com_apple_backup_excludeItem\0";

/// A binary property list with the string "com.apple.backupd", byte for byte
/// what `tmutil addexclusion` writes.
#[cfg(target_os = "macos")]
const BACKUP_EXCLUSION_VALUE: &[u8] = b"bplist00\x5f\x10\x11com.apple.backupd\x08\
    \x00\x00\x00\x00\x00\x00\x01\x01\
    \x00\x00\x00\x00\x00\x00\x00\x01\
    \x00\x00\x00\x00\x00\x00\x00\x00\
    \x00\x00\x00\x00\x00\x00\x00\x1c";

#[cfg(target_os = "macos")]
fn exclude_from_backup(path: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    if unsafe {
        libc::setxattr(
            path.as_ptr(),
            BACKUP_EXCLUSION.as_ptr().cast(),
            BACKUP_EXCLUSION_VALUE.as_ptr().cast(),
            BACKUP_EXCLUSION_VALUE.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Linux and Windows have no shared backup exclusion; see docs/PASSWORDS.md.
#[cfg(not(target_os = "macos"))]
fn exclude_from_backup(_: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Half of the computer's memory below 24 GiB, from 6 to 12 GiB; 16 GiB on
/// larger hosts so many Safes can hold active agents together. Hosts allocate
/// guest pages lazily, and the controller admits open Safes by working set.
fn runtime_memory(physical_mib: u64) -> u64 {
    if physical_mib >= 24 * 1024 {
        16384
    } else {
        (physical_mib / 2).clamp(6144, 12288)
    }
}

/// Every processor of the computer, from 4 to 16, so that one Safe can be
/// given as many. A Safe gets the image's two unless it was given more.
fn runtime_cpus(processors: usize) -> u8 {
    processors.clamp(4, 16) as u8
}

fn physical_memory() -> Result<u64> {
    let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if pages <= 0 || size <= 0 {
        return Err("host_memory_unavailable".into());
    }
    Ok(pages as u64 * size as u64 / 1024 / 1024)
}

struct DesktopPaths {
    prefix: PathBuf,
    entry: PathBuf,
    manage_entry: bool,
    platform: &'static str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DesktopOwner {
    version: u8,
    runtime_directory: PathBuf,
    identity: DesktopIdentity,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
enum DesktopIdentity {
    Preparing,
    Installed { runtime_id: String },
}

fn desktop_owner(
    root: &Path,
    desktop: &DesktopPaths,
    settings: Option<&Settings>,
    preparing: bool,
) -> Result<bool> {
    let Some(owner) = read_record::<DesktopOwner>(&desktop.prefix.join("installation.json"))?
    else {
        return Ok(false);
    };
    if owner.version != 1 || !owner.runtime_directory.is_absolute() {
        return Err("invalid_desktop_installation_record".into());
    }
    let identity_matches = match owner.identity {
        DesktopIdentity::Preparing => preparing,
        DesktopIdentity::Installed { runtime_id } => {
            hex(&runtime_id, 32)
                && settings.is_some_and(|settings| settings.runtime_id == runtime_id)
        }
    };
    if owner.runtime_directory != root.canonicalize()? || !identity_matches {
        return Err("This desktop software belongs to another runtime or its retained metadata is missing; no files were removed. Use a separate desktop installation prefix.".into());
    }
    Ok(true)
}

fn bind_desktop(root: &Path, desktop: &DesktopPaths) -> Result<()> {
    let installation = private_lock(&root.join("installation.lock"))?;
    if !try_lock(&installation)? {
        return Err("runtime_installation_busy".into());
    }
    let settings = Settings::read(&root.join("runtime.json"))?;
    desktop_owner(root, desktop, Some(&settings), true)?;
    write_record(
        &desktop.prefix,
        "installation.json",
        &DesktopOwner {
            version: 1,
            runtime_directory: root.canonicalize()?,
            identity: DesktopIdentity::Installed {
                runtime_id: settings.runtime_id,
            },
        },
    )?;
    Ok(())
}

fn reserve_desktop(root: &Path, desktop: &DesktopPaths) -> Result<()> {
    private_directory(root)?;
    private_directory(&desktop.releases())?;
    let previous = installed_settings(root)?;
    if desktop_owner(root, desktop, previous.as_ref(), true)? {
        return Ok(());
    }
    if fs::read_dir(desktop.releases())?.next().is_some() || desktop.entry_release()?.is_some() {
        return Err("Desktop releases have no current installation ownership record; inspect them before installing".into());
    }
    // Reserve this prefix before copying a release. Failed first installs can
    // resume only against this exact runtime directory.
    write_record(
        &desktop.prefix,
        "installation.json",
        &DesktopOwner {
            version: 1,
            runtime_directory: root.canonicalize()?,
            identity: match previous {
                Some(settings) => DesktopIdentity::Installed {
                    runtime_id: settings.runtime_id,
                },
                None => DesktopIdentity::Preparing,
            },
        },
    )
}

impl DesktopPaths {
    fn current() -> Result<Self> {
        let home = PathBuf::from(std::env::var_os("HOME").ok_or("home_unavailable")?);
        let data = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"));
        Ok(Self {
            prefix: data.join("oblivion-desktop"),
            entry: home.join(".local/bin/oblivion"),
            manage_entry: !desktop_bundle::packaged_entry()?,
            platform: desktop_bundle::platform(),
        })
    }

    fn releases(&self) -> PathBuf {
        self.prefix.join("releases")
    }

    fn can_ignore_entry_for_deploy(&self, root: &Path) -> Result<bool> {
        if !self.manage_entry {
            return Ok(false);
        }
        let releases = self.prefix.canonicalize()?.join("releases");
        // A boot-only deploy has no authority over another prefix's command.
        // Keep command protection when its target could resolve into this prefix.
        if !fs::read_link(&self.entry).is_ok_and(|target| {
            target.is_absolute()
                && !target.starts_with(self.releases())
                && target.canonicalize().is_ok_and(|target| !target.starts_with(releases))
        }) {
            return Ok(false);
        }
        let previous = installed_settings(root)?;
        Ok(previous.is_none() || desktop_owner(root, self, previous.as_ref(), true)?)
    }

    fn lock_installation(&self, wait: Duration) -> Result<PrivateLock> {
        private_directory(&self.prefix)?;
        let lock = private_lock(&self.prefix.join("install.lock"))?;
        let deadline = Instant::now() + wait;
        loop {
            if try_lock(&lock)? {
                return Ok(lock);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("desktop_installation_busy".into());
            }
            std::thread::sleep(remaining.min(Duration::from_millis(20)));
        }
    }

    fn entry_release(&self) -> Result<Option<String>> {
        if !self.manage_entry {
            return Ok(None);
        }
        let info = match fs::symlink_metadata(&self.entry) {
            Ok(info) => info,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !info.file_type().is_symlink() || info.uid() != unsafe { libc::getuid() } {
            return Err("desktop_command_not_owned_by_installer".into());
        }
        let target = fs::read_link(&self.entry)?;
        let relative = target
            .strip_prefix(self.releases())
            .map_err(|_| "desktop_command_not_owned_by_installer")?;
        let parts: Vec<_> = relative.components().collect();
        let Some(identity) = parts.first().and_then(|part| part.as_os_str().to_str()) else {
            return Err("desktop_command_not_owned_by_installer".into());
        };
        if !hex(identity, 64)
            || parts.len() != 3
            || parts[1].as_os_str() != "bin"
            || parts[2].as_os_str() != "oblivion"
        {
            return Err("desktop_command_not_owned_by_installer".into());
        }
        Ok(Some(identity.to_owned()))
    }
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

struct Removal {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Removal {
    fn file(path: PathBuf) -> Result<Self> {
        let info = fs::symlink_metadata(&path)?;
        if !info.is_file()
            || info.uid() != unsafe { libc::getuid() }
            || info.mode() & 0o022 != 0
            || info.nlink() != 1
        {
            return Err("unsafe_desktop_cleanup_file".into());
        }
        Ok(Self {
            path,
            device: info.dev(),
            inode: info.ino(),
        })
    }

    fn remove(&self) -> Result<()> {
        let info = fs::symlink_metadata(&self.path)?;
        if !info.is_file()
            || info.dev() != self.device
            || info.ino() != self.inode
            || info.nlink() != 1
        {
            return Err("desktop_cleanup_file_changed".into());
        }
        fs::remove_file(&self.path)?;
        Ok(())
    }
}

#[derive(Default)]
struct Cleanup {
    files: Vec<Removal>,
    directories: BTreeSet<PathBuf>,
    releases: usize,
    release_ids: BTreeSet<String>,
    boot_files: usize,
    retained: usize,
}

impl Cleanup {
    fn remove(self) -> Result<()> {
        let mut changed = BTreeSet::new();
        for file in self.files {
            changed.insert(
                file.path
                    .parent()
                    .ok_or("invalid_cleanup_directory")?
                    .to_owned(),
            );
            file.remove()?;
        }
        for directory in changed {
            fs::File::open(directory)?.sync_all()?;
        }
        let mut directories: Vec<_> = self.directories.into_iter().collect();
        directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
        for directory in directories {
            // Only individually reviewed files are removed. An unexpected file
            // appearing during collection makes rmdir fail; it is never erased.
            fs::remove_dir(&directory)?;
            fs::File::open(directory.parent().ok_or("invalid_cleanup_directory")?)?.sync_all()?;
        }
        Ok(())
    }
}

fn boot_directory(root: &Path, path: &Path) -> Result<PathBuf> {
    let parent = path.parent().ok_or("invalid_runtime_asset_path")?;
    let name = parent
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("invalid_runtime_asset_path")?;
    if parent.parent() != Some(root)
        || !name.strip_prefix("boot-").is_some_and(|name| hex(name, 32))
    {
        return Err("runtime_asset_outside_managed_directory".into());
    }
    Ok(parent.to_owned())
}

fn cleanup_plan(
    root: &Path,
    desktop: &DesktopPaths,
    settings: &Settings,
    uninstall: bool,
    approved: Option<&BTreeSet<String>>,
) -> Result<Cleanup> {
    let active = boot_directory(root, &settings.kernel)?;
    if settings.kernel != active.join("kernel")
        || settings.initrd != active.join("initrd")
        || settings.disks[0].path != active.join("controller.iso")
    {
        return Err("runtime_asset_layout_changed".into());
    }
    let data = boot_directory(root, &settings.disks[1].path)?;
    if settings.disks[1].path != data.join("storage.raw") {
        return Err("runtime_storage_identity_changed".into());
    }
    // This file is retained even when its original boot assets are obsolete.
    if approved.is_none() {
        Removal::file(settings.disks[1].path.clone())?;
    }
    let mut protected_releases = BTreeSet::new();
    let mut protected_boot = BTreeSet::new();
    if !uninstall {
        protected_releases.insert(settings.bundle.bundle_id.clone());
        protected_boot.insert(active);
        if let Some(identity) = desktop.entry_release()? {
            protected_releases.insert(identity);
        }
        if let Ok(executable) = desktop_bundle::launcher_path() {
            if let Some(release) = executable.parent().and_then(Path::parent) {
                if release.parent() == Some(desktop.releases().as_path()) {
                    if let Some(identity) = release.file_name().and_then(|name| name.to_str()) {
                        protected_releases.insert(identity.to_owned());
                    }
                }
            }
        }
        if let Some(transaction) = pending(root)? {
            protected_releases.insert(transaction.settings.bundle.bundle_id);
            if let Some(previous) = transaction.previous {
                protected_releases.insert(previous);
            }
            protected_boot.insert(boot_directory(root, &transaction.settings.kernel)?);
        }
    }
    let mut plan = Cleanup::default();
    // Software, not Safe data: the downloaded client goes with the releases.
    if uninstall {
        if let Some((directory, files)) = clients::files(root)? {
            for file in files {
                plan.files.push(Removal::file(file)?);
            }
            plan.directories.insert(directory);
        }
    }
    if desktop.releases().try_exists()? {
        private_directory(&desktop.releases())?;
        for (index, entry) in fs::read_dir(desktop.releases())?.enumerate() {
            if index >= 256 {
                return Err("desktop_cleanup_inventory_limit".into());
            }
            let entry = entry?;
            let name = entry.file_name();
            let Some(identity) = name.to_str().filter(|name| hex(name, 64)) else {
                continue;
            };
            if protected_releases.contains(identity) {
                continue;
            }
            if !entry.file_type()?.is_dir() {
                plan.retained += 1;
                continue;
            }
            if approved.is_some_and(|approved| !approved.contains(identity)) {
                plan.retained += 1;
                continue;
            }
            if approved.is_some() && fs::read_dir(entry.path())?.next().is_none() {
                verify_release_directory(&entry.path())?;
                plan.directories.insert(entry.path());
                plan.releases += 1;
                plan.release_ids.insert(identity.to_owned());
                continue;
            }
            let bundle = match if approved.is_some() {
                Bundle::stored_for_removal(&entry.path(), identity, desktop.platform)
            } else {
                Bundle::stored(&entry.path(), identity, desktop.platform)
            } {
                Ok(bundle) => bundle,
                _ => {
                    plan.retained += 1;
                    continue;
                }
            };
            for file in bundle.files() {
                let path = bundle.root.join(&file.path);
                let mut parent = path.parent();
                while let Some(directory) = parent.filter(|path| path.starts_with(&bundle.root)) {
                    if directory.try_exists()? {
                        plan.directories.insert(directory.to_owned());
                    }
                    parent = directory.parent();
                }
                if approved.is_none() || path.try_exists()? {
                    plan.files.push(Removal::file(path)?);
                }
            }
            plan.files
                .push(Removal::file(bundle.root.join("bundle.json"))?);
            plan.releases += 1;
            plan.release_ids.insert(identity.to_owned());
        }
    }
    for (index, entry) in fs::read_dir(root)?.enumerate() {
        if index >= 256 {
            return Err("desktop_cleanup_inventory_limit".into());
        }
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        if !name
            .to_str()
            .and_then(|name| name.strip_prefix("boot-"))
            .is_some_and(|name| hex(name, 32))
            || protected_boot.contains(&path)
        {
            continue;
        }
        let reviewed = (|| -> Result<Option<(Vec<Removal>, bool)>> {
            private_directory(&path)?;
            let Some(record) = read_record::<BootRecord>(&path.join("boot.json"))? else {
                return Ok(None);
            };
            record.bundle.validate()?;
            if record.version != 1 || record.runtime_id != settings.runtime_id {
                return Err("invalid_boot_cleanup_record".into());
            }
            for (index, child) in fs::read_dir(&path)?.enumerate() {
                if index >= 5 {
                    return Err("boot_cleanup_inventory_limit".into());
                }
                let child = child?;
                let name = child.file_name();
                if !["boot.json", "controller.iso", "kernel", "initrd"]
                    .iter()
                    .any(|expected| name == *expected)
                    && child.path() != settings.disks[1].path
                {
                    return Err("unlisted_boot_cleanup_file".into());
                }
            }
            let mut files = Vec::new();
            for (name, expected) in ["controller.iso", "kernel", "initrd"]
                .iter()
                .zip(record.bundle.boot)
            {
                let file = path.join(name);
                match fs::symlink_metadata(&file) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                    Ok(info) if info.len() == expected.bytes => (),
                    Ok(_) => return Err("installed_runtime_integrity_failed".into()),
                }
                let removal = Removal::file(file.clone())?;
                if desktop_bundle::digest(&file)? != expected.sha256 {
                    return Err("installed_runtime_integrity_failed".into());
                }
                files.push(removal);
            }
            Ok(Some((files, path == data)))
        })();
        match reviewed {
            Ok(Some((files, keeps_data))) => {
                plan.boot_files += files.len();
                plan.files.extend(files);
                if !keeps_data {
                    plan.files.push(Removal::file(path.join("boot.json"))?);
                    plan.directories.insert(path);
                }
            }
            _ => plan.retained += 1,
        }
    }
    Ok(plan)
}

/// Returns whether it removed or retained anything, and says so when it did.
fn collect_locked(root: &Path, desktop: &DesktopPaths, uninstall: bool) -> Result<bool> {
    private_directory(root)?;
    let installation = private_lock(&root.join("installation.lock"))?;
    if !try_lock(&installation)? {
        return Err("runtime_installation_busy".into());
    }
    if atomic_intent(root)?.is_some() {
        return Err("Complete the pending Atomic removal first".into());
    }
    let settings = Settings::read(&root.join("runtime.json"))?;
    if !desktop_owner(root, desktop, Some(&settings), false)? {
        return Err("No current desktop installation record; use the matching development bundle installer before removing software".into());
    }
    private_directory(
        settings
            .control_socket
            .parent()
            .ok_or("invalid_runtime_socket")?,
    )?;
    let startup = private_lock(&sidecar(&settings.control_socket, ".startup.lock"))?;
    let running = private_lock(&sidecar(&settings.control_socket, ".lock"))?;
    if !try_lock(&startup)? || !try_lock(&running)? {
        return Err("Oblivion is still running. Run oblivion runtime stop, then try again.".into());
    }
    if uninstall && pending(root)?.is_some() {
        return Err("Complete the matching bundle installation before uninstalling; the update journal was preserved".into());
    }
    let entry = desktop.entry_release()?;
    let plan = cleanup_plan(root, desktop, &settings, uninstall, None)?;
    if uninstall {
        if entry
            .as_ref()
            .is_some_and(|identity| !plan.release_ids.contains(identity))
        {
            return Err(
                "The installed command release could not be verified; no software was removed"
                    .into(),
            );
        }
        write_record(
            root,
            "uninstalled.json",
            &Uninstalled {
                version: 1,
                runtime_id: settings.runtime_id,
            },
        )?;
        if entry.is_some() {
            // Recheck the symlink immediately before unlinking the managed entry.
            if desktop.entry_release()? != entry {
                return Err("desktop_command_changed".into());
            }
            fs::remove_file(&desktop.entry)?;
            fs::File::open(desktop.entry.parent().ok_or("invalid_desktop_command")?)?.sync_all()?;
        }
    }
    let (releases, boot_files, retained) = (plan.releases, plan.boot_files, plan.retained);
    plan.remove()?;
    fs::File::open(root)?.sync_all()?;
    let changed = uninstall || releases + boot_files + retained > 0;
    if changed {
        let packaged = !desktop.manage_entry;
        eprintln!(
            "{}",
            collected(uninstall, packaged, releases, boot_files, retained)
        );
    }
    Ok(changed)
}

/// What a cleanup or an uninstallation removed, in words a person reads.
fn collected(
    uninstall: bool,
    packaged: bool,
    releases: usize,
    boot_files: usize,
    retained: usize,
) -> String {
    let count = |count: usize, one: &str, many: &str| {
        format!("{count} {}", if count == 1 { one } else { many })
    };
    let removed = format!(
        "{} and {}",
        count(releases, "software release", "software releases"),
        count(boot_files, "boot file", "boot files")
    );
    let mut text = if uninstall && packaged {
        // The APT package stays; the next command sets this account up again.
        format!(
            "Oblivion's software was removed for this account: removed {removed}. Your encrypted data was kept; run oblivion to set it up again."
        )
    } else if uninstall {
        format!(
            "Oblivion was uninstalled: removed {removed}. Your encrypted data was kept; install Oblivion again to use it."
        )
    } else {
        format!("Removed {removed} that are no longer used. Your encrypted data was kept.")
    };
    if retained > 0 {
        text.push_str(&format!(
            " {} that Oblivion does not recognize stayed in place.",
            count(retained, "entry", "entries")
        ));
    }
    text
}

fn collect(uninstall: bool) -> Result<()> {
    require_desktop()?;
    let desktop = DesktopPaths::current()?;
    let root = directory()?;
    if !desktop.manage_entry && installed_settings(&root)?.is_none() {
        return Err("runtime_not_installed".into());
    }
    let _installation = desktop.lock_installation(Duration::ZERO)?;
    if !collect_locked(&root, &desktop, uninstall)? {
        eprintln!("Nothing to remove. Encrypted data was preserved.");
    }
    Ok(())
}

/// Stop the runtime first. This removes verified software, never Safe data.
pub fn uninstall() -> Result<()> {
    collect(true)
}

/// Destroy only a verified standalone desktop installation, after review on
/// the controlling terminal. Runtime and installation locks span the review.
pub fn atomic() -> Result<()> {
    require_desktop()?;
    let desktop = DesktopPaths::current()?;
    if !desktop.manage_entry || std::env::var_os("OBLIVION_RUNTIME_DIRECTORY").is_some() {
        return Err("Atomic removal requires the standalone desktop installation".into());
    }
    #[cfg(target_os = "linux")]
    if Path::new(desktop_bundle::PACKAGE_ROOT).join("bin/oblivion").try_exists()? {
        return Err("Atomic removal is unavailable on hosts with the Debian package installed".into());
    }
    let root = directory()?.canonicalize()?;
    let _desktop_lock = desktop.lock_installation(Duration::ZERO)?;
    let launcher = desktop_bundle::launcher_path()?;
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")
        .map_err(|_| "Atomic removal requires an interactive terminal")?;
    atomic_locked(&root, &desktop, &socket_directory()?, &launcher, |disk, releases, retained| {
        writeln!(tty, "Permanently remove this Oblivion installation?")?;
        writeln!(tty, "Encrypted Safes and settings: {disk:?}")?;
        writeln!(tty, "Desktop software: {} ({releases} verified releases)", desktop.prefix.display())?;
        writeln!(tty, "Local launcher: {}", desktop.entry.display())?;
        writeln!(tty, "Runtime files: {}", root.display())?;
        if retained != 0 {
            writeln!(tty, "Unverified runtime entries kept: {retained}")?;
        }
        write!(tty, "Type ATOMIC to delete, or press Enter to cancel: ")?;
        tty.flush()?;
        let mut answer = Vec::new();
        BufReader::new(&mut tty).take(64).read_until(b'\n', &mut answer)?;
        Ok(matches!(answer.as_slice(), b"ATOMIC\n" | b"ATOMIC\r\n"))
    })
}

/// Backend configuration is a distinct current protocol. The launcher-owned
/// bundle binding remains in runtime.json and is verified before this private,
/// fixed VM projection is generated.
fn write_projection(root: &Path, settings: &Settings) -> Result<()> {
    write_record(
        root,
        "vm.json",
        &projection(settings, clients::ready(root).as_deref())?,
    )
}

fn projection(settings: &Settings, clients: Option<&Path>) -> Result<serde_json::Value> {
    let mut wire = serde_json::to_value(settings)?;
    let object = wire
        .as_object_mut()
        .ok_or("invalid_runtime_configuration")?;
    object.remove("bundle");
    // The helper gives this read-only disk the serial the guest looks for. It
    // comes after the runtime's own disks, so their order in the guest does not
    // change: the controller still finds its data disk as vdb.
    if let Some(path) = clients {
        object
            .get_mut("disks")
            .and_then(serde_json::Value::as_array_mut)
            .ok_or("invalid_runtime_configuration")?
            .push(
                serde_json::json!({"path": path, "readOnly": true, "identifier": clients::SERIAL}),
            );
    }
    Ok(wire)
}

fn atomic_locked(
    root: &Path,
    desktop: &DesktopPaths,
    socket_root: &Path,
    launcher: &Path,
    confirm: impl FnOnce(&Path, usize, usize) -> Result<bool>,
) -> Result<()> {
    let installation = private_lock(&root.join("installation.lock"))?;
    if !try_lock(&installation)? {
        return Err("runtime_installation_busy".into());
    }
    let config = root.join("runtime.json");
    let prior = atomic_intent(root)?;
    let current = installed_settings(root)?;
    let settings = current.as_ref().or_else(|| prior.as_ref().map(|intent| &intent.settings))
        .ok_or("No complete verified desktop installation is available for removal")?;
    let owned = desktop_owner(root, desktop, Some(settings), false)?;
    if (!owned && prior.is_none()) || pending(root)?.is_some() {
        return Err("No complete verified desktop installation is available for removal".into());
    }
    if let Some(intent) = &prior {
        if serde_json::to_value(settings)? != serde_json::to_value(&intent.settings)? {
            return Err("atomic_installation_changed".into());
        }
    }
    if settings.control_socket.parent() != Some(socket_root) {
        return Err("invalid_runtime_socket".into());
    }
    private_directory(socket_root)?;
    let _stopped = stopped_locks(&settings.control_socket)?
        .ok_or("Oblivion is still running. Run oblivion runtime stop, then try again.")?;
    let lifecycle = lifecycle::AtomicCleanup::prepare(settings)?;
    let mut sockets = vec![settings.control_socket.clone()];
    if backend() == "qemu-kvm" {
        sockets.extend([".qmp", ".auth", ".media"].map(|suffix| sidecar(&settings.control_socket, suffix)));
    }
    let endpoints = disconnected_sockets(&sockets)?;

    let entry = desktop.entry_release()?;
    let release = prior.as_ref().map(|intent| &intent.entry).or(entry.as_ref())
        .ok_or("No installed Oblivion command was found")?;
    let release_path = desktop.releases().join(release);
    let installed = release_path.join("bin/oblivion");
    if entry.as_ref().is_some_and(|entry| entry != release) || launcher != installed.canonicalize()? {
        return Err("Run Atomic removal from the installed Oblivion command".into());
    }
    let installed = Removal::file(installed)?;
    let launcher_sha256 = desktop_bundle::digest(&installed.path)?;
    if prior.as_ref().is_some_and(|intent| intent.launcher_sha256 != launcher_sha256) {
        return Err("desktop_command_changed".into());
    }
    let mut plan = cleanup_plan(root, desktop, settings, true, prior.as_ref().map(|intent| &intent.releases))?;
    if !plan.release_ids.contains(release) || fs::read_dir(desktop.releases())?.count() != plan.releases {
        return Err("Unverified desktop release files must be reviewed before Atomic removal".into());
    }
    // Keep release manifests until their files and directories are gone. This
    // lets a resumed removal authenticate every remaining listed file.
    let mut manifests = Vec::new();
    plan.files.retain(|file| file.path != installed.path);
    let mut index = 0;
    while index < plan.files.len() {
        let file = &plan.files[index];
        if file.path.file_name().is_some_and(|name| name == "bundle.json")
            && file.path.parent().is_some_and(|parent| parent.parent() == Some(desktop.releases().as_path()))
        {
            let parent = file.path.parent().expect("verified manifest parent");
            plan.directories.remove(parent);
            manifests.push(plan.files.swap_remove(index));
        } else {
            index += 1;
        }
    }
    plan.directories.remove(&release_path);
    plan.directories.remove(&release_path.join("bin"));

    let disk_path = &settings.disks[1].path;
    let data = boot_directory(root, disk_path)?;
    match fs::symlink_metadata(&data) {
        Ok(_) => private_directory(&data)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && prior.is_some() => {}
        Err(error) => return Err(error.into()),
    }
    let boot = data.join("boot.json");
    let disk = if !matches!(fs::symlink_metadata(disk_path), Err(error) if error.kind() == std::io::ErrorKind::NotFound) {
        if prior.as_ref().is_some_and(|intent| intent.data_committed) {
            return Err("runtime_storage_identity_changed".into());
        }
        let record = read_record::<BootRecord>(&boot)?.ok_or("runtime_storage_identity_changed")?;
        record.bundle.validate()?;
        if record.version != 1 || record.runtime_id != settings.runtime_id {
            return Err("runtime_storage_identity_changed".into());
        }
        let disk = atomic_disk(disk_path, &settings.runtime_id)?;
        if prior.as_ref().is_some_and(|intent| disk.device != intent.disk_device || disk.inode != intent.disk_inode) {
            return Err("runtime_storage_identity_changed".into());
        }
        Some(disk)
    } else if prior.is_some() {
        None
    } else {
        return Err("runtime_storage_identity_changed".into());
    };
    let configuration = current.is_some().then(|| Removal::file(config)).transpose()?;
    let owner = owned.then(|| Removal::file(desktop.prefix.join("installation.json"))).transpose()?;
    let projection = root.join("vm.json");
    let vm = read_record::<serde_json::Value>(&projection)?.map(|value| {
        if value["runtimeId"].as_str() != Some(&settings.runtime_id)
            || value["backend"].as_str() != Some(&settings.backend)
        {
            return Err("runtime_configuration_identity_changed".into());
        }
        Removal::file(projection)
    }).transpose()?;
    // Existing collection keeps the data directory even when its boot assets
    // are obsolete. Remove its record only when all its other entries were reviewed.
    let data_record = if boot.try_exists()? && fs::read_dir(&data)?.count()
        == plan.files.iter().filter(|file| file.path.parent() == Some(&data)).count() + 1 + usize::from(disk.is_some())
    {
        let record = read_record::<BootRecord>(&boot)?.ok_or("runtime_storage_identity_changed")?;
        if record.version != 1 || record.runtime_id != settings.runtime_id { return Err("runtime_storage_identity_changed".into()); }
        record.bundle.validate()?;
        Some(Removal::file(boot)?)
    } else { None };
    uninstalled(root, settings)?;
    if !confirm(disk_path, plan.releases, plan.retained + lifecycle.retained())? {
        eprintln!("Atomic removal cancelled.");
        return Ok(());
    }
    if desktop.entry_release()? != entry {
        return Err("desktop_command_changed".into());
    }
    let mut intent = if let Some(intent) = &prior {
        intent.clone()
    } else {
        let disk = disk.as_ref().ok_or("runtime_storage_identity_changed")?;
        let intent = AtomicIntent {
            version: 1,
            settings: settings.clone(),
            entry: release.clone(),
            releases: plan.release_ids.clone(),
            disk_device: disk.device,
            disk_inode: disk.inode,
            launcher_sha256,
            data_committed: false,
        };
        write_record(root, "atomic.json", &intent)?;
        intent
    };
    let result = (|| -> Result<()> {
        remove_disconnected_sockets(endpoints)?;
        lifecycle.remove()?;
        if let Some(vm) = vm { vm.remove()?; }
        plan.remove()?;
        let mut current_manifest = None;
        for manifest in manifests {
            if manifest.path.parent() == Some(&release_path) {
                current_manifest = Some(manifest);
                continue;
            }
            manifest.remove()?;
            fs::remove_dir(manifest.path.parent().ok_or("invalid_cleanup_directory")?)?;
        }
        // The launcher and intent remain available if any software cleanup
        // fails. Commit irreversible data removal only after it succeeds.
        if let Some(disk) = disk {
            disk.remove()?;
            fs::File::open(&data)?.sync_all()?;
        }
        if !intent.data_committed {
            intent.data_committed = true;
            write_record(root, "atomic.json", &intent)?;
        }
        if let Some(record) = data_record {
            record.remove()?;
            fs::remove_dir(&data)?;
        }
        if let Some(configuration) = configuration { configuration.remove()?; }
        clear_uninstalled(root, settings)?;
        if let Some(owner) = owner { owner.remove()?; }
        fs::File::open(&desktop.prefix)?.sync_all()?;
        fs::File::open(root)?.sync_all()?;
        if entry.is_some() {
            if desktop.entry_release()? != entry { return Err("desktop_command_changed".into()); }
            fs::remove_file(&desktop.entry)?;
            fs::File::open(desktop.entry.parent().ok_or("invalid_cleanup_directory")?)?.sync_all()?;
        }
        installed.remove()?;
        if let Some(manifest) = current_manifest { manifest.remove()?; }
        fs::remove_dir(release_path.join("bin"))?;
        fs::remove_dir(&release_path)?;
        fs::File::open(desktop.releases())?.sync_all()?;
        fs::remove_file(root.join("atomic.json"))?;
        fs::File::open(root)?.sync_all()?;
        Ok(())
    })();
    result.map_err(|error| format!("Atomic removal incomplete ({error}). If the launcher remains, retry {:?} runtime atomic.", installed.path))?;
    eprintln!("Oblivion removed. Private coordination lock files and parent directories were kept.");
    Ok(())
}

fn atomic_disk(path: &Path, runtime_id: &str) -> Result<Removal> {
    let removal = Removal::file(path.to_owned())?;
    let mut file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    let info = file.metadata()?;
    if info.dev() != removal.device || info.ino() != removal.inode || info.mode() & 0o077 != 0 {
        return Err("runtime_storage_identity_changed".into());
    }
    let mut header = [0; 4096];
    file.read_exact(&mut header)?;
    let marker = format!("OBLIVION-RUNTIME-1\n{runtime_id}\n");
    let initial = header.strip_prefix(marker.as_bytes()).is_some_and(|tail| tail.iter().all(|byte| *byte == 0));
    // The controller replaces the initialization marker with an ext4 volume
    // whose label and UUID are bound to the same runtime identity.
    let initialized = header[1080..1082] == [0x53, 0xef]
        && &header[1144..1160] == b"OBLIVION-RUNTIME"
        && header[1128..1144].iter().map(|byte| format!("{byte:02x}")).collect::<String>() == runtime_id;
    if !initial && !initialized {
        return Err("runtime_storage_identity_changed".into());
    }
    Ok(removal)
}

pub fn gc() -> Result<()> {
    collect(false)
}

const GIB: u64 = 1024 * 1024 * 1024;

/// Enlarge the stopped runtime's disk to `gib` GiB. Only its length changes
/// here: the controller grows its filesystem and the encrypted archive the
/// next time Oblivion unlocks for writing. The file stays sparse, so the host
/// gives it space only as the archive fills.
pub fn grow_storage(gib: u64) -> Result<()> {
    require_desktop()?;
    let desktop = DesktopPaths::current()?;
    let root = directory()?;
    let _desktop = desktop.lock_installation(Duration::ZERO)?;
    private_directory(&root)?;
    let installation = private_lock(&root.join("installation.lock"))?;
    if !try_lock(&installation)? {
        return Err("runtime_installation_busy".into());
    }
    if atomic_intent(&root)?.is_some() {
        return Err("Complete the pending Atomic removal first".into());
    }
    let settings = installed_settings(&root)?.ok_or("runtime_not_installed")?;
    let disk = &settings.disks[1].path;
    if *disk != boot_directory(&root, disk)?.join("storage.raw") {
        return Err("runtime_storage_identity_changed".into());
    }
    let free = lifecycle::change_stopped(
        &settings,
        || sockets_left(&settings.control_socket),
        || enlarge_disk(disk, gib * GIB),
    )?;
    println!(
        "The runtime disk is now {gib} GiB. Oblivion enlarges the encrypted archive the next time you unlock it."
    );
    if let Some(free) = free {
        eprintln!(
            "This computer has {} GiB free where the disk is kept. The archive can store only what fits there.",
            free / GIB
        );
    }
    Ok(())
}

/// Set the length of the runtime's own disk file, never shorter. Returns the
/// host's free space where the file is kept when it is less than the space
/// the file may still take.
fn enlarge_disk(disk: &Path, bytes: u64) -> Result<Option<u64>> {
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(disk)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err("runtime_storage_identity_changed".into());
    }
    if bytes <= metadata.len() {
        return Err(format!(
            "The runtime disk is already {} GiB. Choose a larger size.",
            metadata.len() / GIB
        )
        .into());
    }
    file.set_len(bytes)?;
    file.sync_all()?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(file.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Ok(None);
    }
    let stats = unsafe { stats.assume_init() };
    let unallocated = bytes.saturating_sub(metadata.blocks() * 512);
    let free = u64::from(stats.f_bavail).saturating_mul(u64::from(stats.f_frsize));
    Ok((free < unallocated).then_some(free))
}

/// Install a development bundle for this account. App release publication and
/// boot activation are retryable; the encrypted persistence file is never copied
/// into a release, replaced, or removed by this operation.
pub fn install_bundle(path: &Path) -> Result<()> {
    if install_desktop(path)?.manage_entry {
        eprintln!(
            "Development bundle installed. Run ~/.local/bin/oblivion; add ~/.local/bin to PATH if needed."
        );
    }
    Ok(())
}

/// Install a bundle's command and runtime image together, first install or update.
fn install_desktop(path: &Path) -> Result<DesktopPaths> {
    require_desktop()?;
    let bundle = Bundle::read(path)?;
    preflight_with(&bundle.root.join("bin/oblivion-vm"))?;
    let desktop = DesktopPaths::current()?;
    let installation = desktop.lock_installation(Duration::ZERO)?;
    publish_bundle(&directory()?, &socket_directory()?, &desktop, &bundle)?;
    clients::ensure(&directory()?, clients::RETRY);
    drop(installation);
    Ok(desktop)
}

fn publish_bundle(
    root: &Path,
    sockets: &Path,
    desktop: &DesktopPaths,
    bundle: &Bundle,
) -> Result<PathBuf> {
    finish_atomic_tail(root, desktop, bundle.id())?;
    reserve_desktop(root, desktop)?;
    let command_directory = if desktop.manage_entry {
        let directory = desktop.entry.parent().ok_or("invalid_desktop_command")?;
        if !directory.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(directory)?;
        }
        let info = fs::symlink_metadata(directory)?;
        // ~/.local/bin may predate Oblivion, made with Debian's umask 002.
        if !info.is_dir() || !oblivion_transfer::owner_controlled(&info) {
            return Err("unsafe_desktop_command_directory".into());
        }
        desktop.entry_release()?;
        Some(directory)
    } else {
        None
    };
    let installed = publish_release(desktop, bundle)?;
    activate_bundle(root, sockets, desktop, &installed, command_directory)
}

fn activate_bundle(
    root: &Path,
    sockets: &Path,
    desktop: &DesktopPaths,
    installed: &Bundle,
    command_directory: Option<&Path>,
) -> Result<PathBuf> {
    let launcher = installed.root.join("bin/oblivion");
    change_bundle(root, sockets, installed, true, true)?;
    bind_desktop(root, desktop)?;
    if let Some(directory) = command_directory {
        let temporary = directory.join(format!("oblivion-pending-{}", random_id()?));
        std::os::unix::fs::symlink(&launcher, &temporary)?;
        if let Err(error) = fs::rename(&temporary, &desktop.entry) {
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
        fs::File::open(directory)?.sync_all()?;
    }
    finish_activation(root, installed)?;
    if collect_locked(root, desktop, false).is_err() {
        eprintln!(
            "Installation completed; old software cleanup remains pending. Stop the runtime and run oblivion runtime gc."
        );
    }
    Ok(launcher)
}

#[cfg(any(target_os = "linux", test))]
fn resume_packaged(root: &Path, sockets: &Path, desktop: &DesktopPaths) -> Result<Option<PathBuf>> {
    let Some(transaction) = pending(root)? else {
        return Ok(None);
    };
    let current = installed_settings(root)?;
    if !desktop_owner(root, desktop, current.as_ref(), true)? {
        return Err("The interrupted runtime has no desktop installation owner".into());
    }
    let identity = &transaction.settings.bundle.bundle_id;
    let release = desktop.releases().join(identity);
    let candidate = Bundle::stored(&release, identity, desktop.platform)?;
    // The package may already contain a different release. Complete only the
    // retained candidate recorded by the original activation.
    let _progress = progress::Progress::start("Finishing the interrupted setup…", Instant::now());
    activate_bundle(root, sockets, desktop, &candidate, None).map(Some)
}

fn publish_release(desktop: &DesktopPaths, bundle: &Bundle) -> Result<Bundle> {
    let releases = desktop.releases();
    let destination = releases.join(bundle.id());
    if fs::symlink_metadata(&destination).is_ok() {
        return Bundle::stored(&destination, bundle.id(), desktop.platform);
    } else {
        let pending = releases.join(format!("pending-{}", random_id()?));
        fs::DirBuilder::new().mode(0o700).create(&pending)?;
        let staged = (|| -> Result<()> {
            for file in bundle.files() {
                let target = pending.join(&file.path);
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o755)
                    .create(target.parent().ok_or("invalid_desktop_bundle_path")?)?;
                let mut source = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(bundle.root.join(&file.path))?;
                let mut output = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(if file.executable { 0o755 } else { 0o644 })
                    .open(&target)?;
                std::io::copy(&mut source, &mut output)?;
                output.sync_all()?;
                if output.metadata()?.len() != file.bytes
                    || desktop_bundle::digest(&target)? != file.sha256
                {
                    return Err("desktop_bundle_changed_during_install".into());
                }
            }
            let manifest = bundle.manifest_bytes()?;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(pending.join("bundle.json"))?;
            output.write_all(&manifest)?;
            output.sync_all()?;
            Bundle::stored(&pending, bundle.id(), desktop.platform)?;
            let mut directories = vec![pending.clone()];
            let mut index = 0;
            while index < directories.len() {
                for entry in fs::read_dir(&directories[index])? {
                    let entry = entry?;
                    if entry.file_type()?.is_dir() {
                        directories.push(entry.path());
                    }
                }
                index += 1;
            }
            for directory in directories.into_iter().rev() {
                fs::File::open(directory)?.sync_all()?;
            }
            fs::rename(&pending, &destination)?;
            fs::File::open(&releases)?.sync_all()?;
            Ok(())
        })();
        if staged.is_err() {
            let _ = fs::remove_dir_all(&pending);
        }
        staged?;
    }
    Bundle::stored(&destination, bundle.id(), desktop.platform)
}

#[cfg(any(target_os = "linux", test))]
fn packaged_current(
    root: &Path,
    desktop: &DesktopPaths,
    incoming: &str,
    enroll: bool,
) -> Result<Option<PathBuf>> {
    if pending(root)?.is_some() {
        if enroll {
            return Ok(None);
        }
        return Err(
            "Complete the matching desktop package activation before starting the runtime".into(),
        );
    }
    let Some(settings) = installed_settings(root)? else {
        if enroll {
            return Ok(None);
        }
        return Err("Open Oblivion once to prepare its runtime".into());
    };
    if !desktop_owner(root, desktop, Some(&settings), false)? {
        return Err("The existing runtime has no desktop installation owner".into());
    }
    if uninstalled(root, &settings)? {
        if enroll {
            return Ok(None);
        }
        return Err("Open Oblivion again to reinstall its runtime software".into());
    }
    if enroll && settings.bundle.bundle_id != incoming {
        private_directory(
            settings
                .control_socket
                .parent()
                .ok_or("invalid_runtime_socket")?,
        )?;
        if stopped_locks(&settings.control_socket)?.is_some() {
            return Ok(None);
        }
        eprintln!("The desktop update will apply after the protected runtime stops.");
    }
    let release = desktop.releases().join(&settings.bundle.bundle_id);
    let bundle = Bundle::deployed(&release, &settings.bundle, desktop.platform)?;
    Ok(Some(bundle.root.join("bin/oblivion")))
}

#[cfg(target_os = "linux")]
pub fn packaged_launcher(enroll: bool) -> Result<PathBuf> {
    require_desktop()?;
    if !desktop_bundle::packaged_entry()? {
        return Err("desktop_package_entry_required".into());
    }
    let desktop = DesktopPaths::current()?;
    let root = directory()?;
    if !enroll && installed_settings(&root)?.is_none() {
        return Err("Open Oblivion once to prepare its runtime".into());
    }
    // APT's entrypoint checks the current release on every invocation. Let
    // another terminal finish that short check without bypassing the lock or
    // waiting indefinitely for an installation or an interactive removal.
    let _installation = desktop.lock_installation(Duration::from_secs(2))?;
    let launcher = packaged_release(&root, &desktop, enroll)?;
    // APT cannot download for each account. Until this account has the pinned
    // client, every start tries again, also after an activation that stopped
    // before its download. The runtime attaches the image when it starts.
    clients::ensure(&root, "Oblivion tries again the next time it starts.");
    Ok(launcher)
}

/// The active release's launcher, after activating the package's release when
/// it is new or finishing an interrupted activation.
#[cfg(target_os = "linux")]
fn packaged_release(root: &Path, desktop: &DesktopPaths, enroll: bool) -> Result<PathBuf> {
    let sockets = socket_directory()?;
    if enroll {
        if let Some(launcher) = resume_packaged(root, &sockets, desktop)? {
            return Ok(launcher);
        }
    }
    let bundle = Bundle::current()?;
    if let Some(launcher) = packaged_current(root, desktop, bundle.id(), enroll)? {
        return Ok(launcher);
    }
    // The fixed, package-owned helper is verified before it can offer setup.
    // Its probe passes before publication can allocate any private backing.
    bundle.verify_native()?;
    preflight_with(&bundle.root.join("bin/oblivion-vm"))?;
    let published = {
        let _progress = progress::Progress::start("Setting up Oblivion for this account…", Instant::now());
        publish_bundle(root, &sockets, desktop, &bundle)
    };
    match published {
        Err(error) if error.is::<RuntimeBusy>() => {
            eprintln!("The desktop update will apply after the protected runtime stops.");
            packaged_current(root, desktop, bundle.id(), false)?.ok_or_else(|| RuntimeBusy.into())
        }
        result => result,
    }
}

/// Whether this account has never set the packaged runtime up. A command that
/// only reads then has nothing to read, and answers so before the first
/// start copies the runtime and downloads the agents (L-301).
#[cfg(target_os = "linux")]
pub fn packaged_unprepared() -> Result<bool> {
    require_desktop()?;
    Ok(installed_settings(&directory()?)?.is_none())
}

#[cfg(target_os = "linux")]
pub fn observe_packaged() -> Result<()> {
    require_desktop()?;
    let root = directory()?;
    // Any command but status sets the packaged runtime up for this account.
    let settings = installed_settings(&root)?
        .ok_or("Oblivion is not set up for this account yet. Run oblivion to set it up.")?;
    if uninstalled(&root, &settings)? {
        return Err(PACKAGED_UNINSTALLED.into());
    }
    control_environment(&settings);
    Ok(())
}

#[cfg(target_os = "linux")]
const PACKAGED_UNINSTALLED: &str = "Oblivion's software was removed for this account and its encrypted data kept. Run oblivion to set it up again.";

fn finish_activation(root: &Path, bundle: &Bundle) -> Result<()> {
    let installation = private_lock(&root.join("installation.lock"))?;
    if !try_lock(&installation)? {
        return Err("runtime_installation_busy".into());
    }
    let Some(transaction) = pending(root)? else {
        return Ok(());
    };
    let current = Settings::read(&root.join("runtime.json"))?;
    if transaction.settings.bundle.bundle_id != bundle.id()
        || serde_json::to_value(&transaction.settings)? != serde_json::to_value(&current)?
    {
        return Err("runtime_update_requires_matching_bundle_installer".into());
    }
    fs::remove_file(root.join("update.pending.json"))?;
    fs::File::open(root)?.sync_all()?;
    Ok(())
}

fn write_settings(root: &Path, settings: &Settings) -> Result<()> {
    settings.validate()?;
    write_record(root, "runtime.json", settings)
}

fn write_record(root: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let pending = root.join(format!("runtime-{}.pending", random_id()?));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        file.write_all(&serde_json::to_vec_pretty(value)?)?;
        file.sync_all()?;
        fs::rename(&pending, root.join(name))?;
        fs::File::open(root)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&pending);
    }
    result
}

fn prepare_connection() -> Result<Settings> {
    #[cfg(target_os = "macos")]
    if std::env::var_os("OBLIVION_RUNTIME_DIRECTORY").is_none() {
        let (current, earlier) = mac_directories()?;
        move_runtime(&earlier, &current)?;
    }
    let root = directory()?;
    if mode()? == Mode::Desktop && atomic_intent(&root)?.is_some() {
        return Err("Complete the pending Atomic removal before starting Oblivion".into());
    }
    let path = root.join("runtime.json");
    if !path.is_file() {
        return Err(if mode()? == Mode::Live { "The Live runtime has not been prepared. Run oblivion to choose its storage mode." } else { "Oblivion is not installed yet. Run its installer, or sh install.sh in the folder where you extracted Oblivion." }.into());
    }
    private_directory(&root)?;
    let settings = Settings::read(&path)?;
    if uninstalled(&root, &settings)? {
        return Err("Oblivion was uninstalled and its encrypted data kept. To use that data, install it again: run its installer, or sh install.sh in the folder where you extracted Oblivion.".into());
    }
    private_directory(
        settings
            .control_socket
            .parent()
            .ok_or("invalid_runtime_socket")?,
    )?;
    control_environment(&settings);
    Ok(settings)
}

/// An installation made before its folder ended in .noindex moves there, so
/// that Spotlight drops what it indexed. Renaming the folder is enough: the
/// files, their Time Machine exclusion and storage.raw itself stay as they are.
/// It moves only while the runtime is stopped and nothing installs; otherwise
/// a later start moves it.
#[cfg(any(target_os = "macos", test))]
fn move_runtime(earlier: &Path, current: &Path) -> Result<()> {
    let _moving = if fs::symlink_metadata(current).is_err() {
        if fs::symlink_metadata(earlier).is_err() {
            return Ok(());
        }
        let installation = private_lock(&earlier.join("installation.lock"))?;
        if !try_lock(&installation)?
            || atomic_intent(earlier)?.is_some()
            || pending(earlier)?.is_some()
        {
            return Ok(());
        }
        let Some(settings) = installed_settings(earlier)? else {
            return Ok(());
        };
        let socket = &settings.control_socket;
        if socket.starts_with(earlier) {
            return Ok(());
        }
        private_directory(socket.parent().ok_or("invalid_runtime_socket")?)?;
        let Some(stopped) = stopped_locks(socket)? else {
            return Ok(());
        };
        fs::rename(earlier, current)?;
        fs::File::open(current.parent().ok_or("invalid_runtime_directory")?)?.sync_all()?;
        Some((installation, stopped))
    } else {
        None
    };
    // Also completes a move that stopped before runtime.json was rewritten.
    let Some(mut settings) = installed_settings(current)? else {
        return Ok(());
    };
    let [image, storage] = &mut settings.disks;
    let mut paths = [
        &mut settings.kernel,
        &mut settings.initrd,
        &mut image.path,
        &mut storage.path,
    ];
    if !paths.iter().all(|path| path.starts_with(earlier)) {
        return Ok(());
    }
    for path in &mut paths {
        let moved = current.join(path.strip_prefix(earlier)?);
        **path = moved;
    }
    write_settings(current, &settings)
}

fn control_environment(settings: &Settings) {
    // At launcher startup there are no worker threads. The selected profile owns
    // transport routing; environment inherited from a shell cannot select another.
    unsafe {
        std::env::set_var("OBLIVION_RUNTIME_MODE", "desktop");
        std::env::set_var("OBLIVION_CONTROL_SOCKET", &settings.control_socket);
    }
}

pub fn request_live_storage(ephemeral: Option<bool>) -> Result<()> {
    #[cfg(target_os = "linux")]
    if mode()? == Mode::Live {
        unsafe {
            match ephemeral {
                Some(true) => std::env::set_var("OBLIVION_LIVE_STORAGE_REQUEST", "ephemeral"),
                Some(false) => std::env::set_var("OBLIVION_LIVE_STORAGE_REQUEST", "persistent"),
                None => std::env::remove_var("OBLIVION_LIVE_STORAGE_REQUEST"),
            }
        }
    }
    let _ = ephemeral;
    Ok(())
}

pub fn choose_live_storage() -> Result<()> {
    #[cfg(target_os = "linux")]
    if mode()? == Mode::Live { return live::reset(); }
    Err("Storage-mode selection is available only on Debian Live".into())
}

pub fn live_media() -> Result<()> {
    #[cfg(target_os = "linux")]
    if mode()? == Mode::Live {
        return live::media();
    }
    Err("USB media listing is available only on Oblivion Live".into())
}

pub fn start() -> Result<()> {
    ensure_as(lifecycle::Kind::Resident, true).map(drop)
}

/// Keep physical storage review on the trusted terminal, before the Live TUI.
/// The manager's initial status request starts the VM while its logo renders.
pub fn prepare_manager() -> Result<()> {
    unsafe {
        std::env::remove_var("OBLIVION_SHOW_INTRO");
    }
    #[cfg(target_os = "linux")]
    if mode()? == Mode::Live {
        let root = directory()?;
        live::prepare(&root, &root.join("runtime.json"))?;
        let settings = prepare_connection()?;
        lifecycle::register(&settings, lifecycle::Kind::Manager)?;
        live::intro()?;
        return Ok(());
    }
    ensure_as(lifecycle::Kind::Manager, true).map(drop)
}

pub fn ensure() -> Result<()> {
    ensure_as(lifecycle::Kind::Command, true).map(drop)
}

pub fn ensure_quiet() -> Result<()> {
    ensure_as(lifecycle::Kind::Command, false).map(drop)
}

/// Whether the runtime runs, for status. On a desktop a status request only
/// looks: it never starts a stopped runtime. Live starts its runtime with the
/// manager's first status request.
pub fn ensure_status() -> Result<bool> {
    ensure_as(
        match mode()? {
            Mode::Desktop => lifecycle::Kind::Look,
            Mode::Live => lifecycle::Kind::Observation,
        },
        true,
    )
}

/// What the storage of a stopped desktop runtime holds, read without
/// starting it: the answer its controller would give (L-107, M-104, W-303).
pub use oblivion_wire::runtime_storage::Stopped;

/// A stopped desktop runtime, found without starting it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoppedRuntime {
    /// What its storage holds. None: it could not be read or understood.
    pub storage: Option<Stopped>,
    /// It ended without the stop its supervisor records, as after kill -9,
    /// and left what only oblivion runtime recover clears: no start, and so
    /// no repair or unlock, succeeds before that (L-501).
    pub recover: bool,
}

impl StoppedRuntime {
    /// What it needs before Oblivion can unlock again, in order.
    pub fn need(&self) -> Option<oblivion_cli::controller::Need> {
        use oblivion_cli::controller::Need;
        match (self.recover, self.storage) {
            (true, Some(Stopped::NeedsRepair)) => Some(Need::RecoverThenRepair),
            (true, _) => Some(Need::Recover),
            (false, Some(Stopped::NeedsRepair)) => Some(Need::Repair),
            (false, _) => None,
        }
    }
}

/// A stopped desktop runtime, found without starting it. Its archive and
/// Safes live only in the running controller, so commands that only read can
/// say that Oblivion is locked instead of starting it (L-107), that no
/// archive exists yet, that the archive needs a repair (M-104), or that
/// oblivion runtime recover comes first (L-501). The manager starts and keeps
/// its runtime itself, so its commands never ask.
pub fn stopped_desktop() -> Result<Option<StoppedRuntime>> {
    if from_manager() {
        return Ok(None);
    }
    stopped_status()
}

/// The same for status, which only reports: the manager's status reads it
/// too, so that it names the same step (L-502).
pub fn stopped_status() -> Result<Option<StoppedRuntime>> {
    if mode()? != Mode::Desktop {
        return Ok(None);
    }
    let settings = prepare_connection()?;
    let left = || sockets_left(&settings.control_socket);
    let Some(recover) = lifecycle::found_stopped(&settings, left)? else {
        return Ok(None);
    };
    Ok(Some(StoppedRuntime {
        storage: stopped_storage(&settings.disks[1].path),
        recover,
    }))
}

/// What a start says when the runtime ended without the stop its supervisor
/// records, as after kill -9, and left what only oblivion runtime recover
/// clears: that step first, then the repair its storage needs (L-501, M-104).
/// Its supervisor is gone, so no backend keeps using the storage.
fn stopped_unexpectedly(settings: &Settings) -> &'static str {
    match stopped_storage(&settings.disks[1].path) {
        Some(Stopped::NeedsRepair) => oblivion_cli::controller::RECOVER_THEN_REPAIR,
        _ => oblivion_cli::controller::RECOVER_RUNTIME,
    }
}

/// Reads the runtime's storage as its next start would find it: the ext4
/// superblock with the rule of runtime-prepare.py's probe_disk (M-104), then
/// whether the root directory holds the archive, as the controller decides
/// general_present (W-303). It is read only once the runtime is found stopped:
/// while Oblivion is unlocked a running controller keeps it mounted for
/// writing, which reads the same as a crash. None when it cannot be read or
/// understood: the caller then starts the runtime and asks it.
fn stopped_storage(path: &Path) -> Option<Stopped> {
    use std::os::unix::fs::FileExt;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    oblivion_wire::runtime_storage::probe(|offset, buffer| file.read_exact_at(buffer, offset))
}

/// Returns false only when a look found the runtime stopped. Every other
/// caller starts the runtime or fails.
fn ensure_as(kind: lifecycle::Kind, show_progress: bool) -> Result<bool> {
    #[cfg(target_os = "linux")]
    if mode()? == Mode::Live {
        let root = directory()?;
        live::prepare(&root, &root.join("runtime.json"))?;
    }
    let settings = prepare_connection()?;
    if !lifecycle::register(&settings, kind)? {
        return Ok(false);
    }
    // A look waits only while the runtime runs or another command starts it.
    let looking = matches!(kind, lifecycle::Kind::Look);
    let bundle = Bundle::current()?;
    if bundle.id() != settings.bundle.bundle_id || bundle.source() != settings.bundle.source_sha256
    {
        return Err(
            "Desktop binary and runtime image differ; rerun the matching bundle installer".into(),
        );
    }
    let root = directory()?;
    if pending(&root)?.is_some() {
        let installation = private_lock(&root.join("installation.lock"))?;
        if !try_lock(&installation)? {
            return Err("runtime_installation_busy".into());
        }
        let transaction = pending(&root)?.ok_or("runtime_update_journal_changed")?;
        if transaction.settings.bundle.bundle_id != bundle.id()
            || serde_json::to_value(&transaction.settings)? != serde_json::to_value(&settings)?
        {
            return Err("runtime_update_requires_matching_bundle_installer".into());
        }
        verify_boot(&settings)?;
        bundle.verify_native()?;
        fs::remove_file(root.join("update.pending.json"))?;
        fs::File::open(&root)?.sync_all()?;
    }
    let socket = &settings.control_socket;
    let deadline = Instant::now() + Duration::from_secs(390);
    if crate::remote_control::probe(socket, Duration::from_secs(2)).is_ok() {
        return ready(&settings).map(|()| true);
    }
    let startup_lock = private_lock(&sidecar(socket, ".startup.lock"))?;
    let mut owns_startup = false;
    let mut child: Option<std::process::Child> = None;
    // A running runtime that does not answer at once is busy, not starting.
    // It gets two minutes; then the command says that it did nothing, so a
    // lock is never silently lost.
    let was_running = lifecycle::running(&settings)?;
    let busy_deadline = Instant::now() + Duration::from_secs(120);
    if show_progress {
        eprintln!(
            "{}",
            if was_running {
                "Waiting for the protected runtime…"
            } else {
                "Preparing the protected runtime…"
            }
        );
    }
    let waiting_since = Instant::now();
    let mut spinner = None;
    loop {
        if looking && !lifecycle::running(&settings)? {
            return Ok(false);
        }
        if !lifecycle::owner_alive(&settings)? { return Err("runtime_owner_lost".into()); }
        if let Some(child) = child.as_mut() {
            if child.try_wait()?.is_some() {
                return Err("Runtime startup failed. Inspect oblivion-vm capabilities and the installed image.".into());
            }
        }
        if !owns_startup && !looking {
            owns_startup = try_lock(&startup_lock)?;
        }
        if owns_startup && child.is_none() {
            // Its checks can ask for KVM access or warn about swap.
            spinner = None;
            child = lifecycle::launch(&settings, || {
                preflight()?;
                bundle.verify_native()?;
                verify_boot(&settings)?;
                // This start holds the backend lock: no backend runs.
                if sockets_left(socket) {
                    return Err(stopped_unexpectedly(&settings).into());
                }
                protect_from_backup(&settings.disks[1].path);
                write_projection(&root, &settings)
            })?;
        }
        let busy = was_running && child.is_none();
        if show_progress && spinner.is_none() {
            spinner = Some(progress::Progress::start(
                if busy { "Waiting for an answer…" } else { "Starting the virtual machine…" },
                waiting_since,
            ));
        }
        let (limit, late) = if busy {
            (busy_deadline, "runtime_not_answering")
        } else {
            (deadline, "Runtime is still starting. Retry after its controller becomes ready.")
        };
        let remaining = limit.checked_duration_since(Instant::now()).ok_or(late)?;
        if crate::remote_control::probe(socket, remaining.min(Duration::from_secs(2))).is_ok() {
            drop(spinner);
            return ready(&settings).map(|()| true);
        }
        let Some(remaining) = limit.checked_duration_since(Instant::now()) else {
            return Err(late.into());
        };
        std::thread::sleep(remaining.min(Duration::from_millis(250)));
    }
}

fn ready(settings: &Settings) -> Result<()> {
    lifecycle::admit(settings)?;
    #[cfg(target_os = "linux")]
    if mode()? == Mode::Live { live::activate_ram()?; }
    Ok(())
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// The sockets the backend binds: its control socket and, on Linux, its QMP,
/// auth and media sockets beside it.
fn backend_sockets(socket: &Path) -> Vec<PathBuf> {
    let mut sockets = vec![socket.to_owned()];
    if backend() == "qemu-kvm" {
        sockets.extend([".qmp", ".auth", ".media"].map(|suffix| sidecar(socket, suffix)));
    }
    sockets
}

/// Whether a backend that ended before its cleanup, as after kill -9, left
/// sockets that no start adopts. Linux never silently adopts an old QMP or
/// control socket: oblivion runtime recover removes them, under both election
/// and lifetime locks (L-501). The macOS helper itself replaces a control
/// socket whose listener is gone, under its exclusive runtime lock.
fn sockets_left(socket: &Path) -> bool {
    backend() == "qemu-kvm"
        && backend_sockets(socket)
            .iter()
            .any(|path| fs::symlink_metadata(path).is_ok())
}

/// Explicitly recover sockets only after all owners and listeners have gone.
pub fn recover() -> Result<()> {
    let settings = prepare_connection()?;
    lifecycle::recovering(&settings)?;
    let startup = private_lock(&sidecar(&settings.control_socket, ".startup.lock"))?;
    let running = private_lock(&sidecar(&settings.control_socket, ".lock"))?;
    if !try_lock(&startup)? || !try_lock(&running)? {
        return Err("runtime_still_running".into());
    }
    recover_sockets(&backend_sockets(&settings.control_socket), Duration::from_secs(2))?;
    lifecycle::recovered(&settings)
}

#[derive(Debug)]
struct RecoverySocketBusy;

impl std::fmt::Display for RecoverySocketBusy {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("runtime_socket_still_active")
    }
}

impl std::error::Error for RecoverySocketBusy {}

fn recover_sockets(paths: &[PathBuf], wait: Duration) -> Result<()> {
    let deadline = Instant::now() + wait;
    loop {
        match disconnected_sockets(paths) {
            // A Linux QEMU child can still be releasing an endpoint after
            // its helper and supervisor have exited. Keep both startup locks
            // held and recheck all endpoints before removing any of them.
            Err(error) if error.is::<RecoverySocketBusy>() && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            result => return remove_disconnected_sockets(result?),
        }
    }
}

fn disconnected_sockets(paths: &[PathBuf]) -> Result<Vec<(PathBuf, u64, u64)>> {
    use std::io::{Error, ErrorKind};
    let mut disconnected = Vec::new();
    for path in paths {
        let info = match fs::symlink_metadata(path) {
            Ok(info) => info,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if !info.file_type().is_socket()
            || info.uid() != unsafe { libc::getuid() }
            || info.mode() & 0o077 != 0
        {
            return Err("unsafe_runtime_socket".into());
        }
        match crate::remote_control::connect_peer(path, Duration::from_millis(100)) {
            Ok(_) => return Err(RecoverySocketBusy.into()),
            Err(error) => match error.downcast_ref::<Error>().map(Error::kind) {
                Some(ErrorKind::ConnectionRefused) => {
                    disconnected.push((path.to_owned(), info.dev(), info.ino()));
                }
                Some(ErrorKind::NotFound | ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    return Err(RecoverySocketBusy.into());
                }
                _ => return Err(error),
            },
        }
    }
    Ok(disconnected)
}

fn remove_disconnected_sockets(disconnected: Vec<(PathBuf, u64, u64)>) -> Result<()> {
    for (path, device, inode) in disconnected {
        let info = fs::symlink_metadata(&path)?;
        if info.dev() != device || info.ino() != inode || !info.file_type().is_socket() {
            return Err("runtime_socket_changed".into());
        }
        fs::remove_file(path)?;
    }
    Ok(())
}

struct PrivateLock(fs::File);

impl AsRawFd for PrivateLock {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl Drop for PrivateLock {
    fn drop(&mut self) {
        // A concurrent fork can keep the open file description alive until exec.
        unsafe { libc::flock(self.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn private_lock(path: &Path) -> Result<PrivateLock> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::getuid() }
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        return Err("unsafe_runtime_lock".into());
    }
    Ok(PrivateLock(file))
}

fn try_lock(file: &PrivateLock) -> Result<bool> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::WouldBlock {
        return Ok(false);
    }
    Err(error.into())
}

pub fn stop() -> Result<()> {
    let settings = prepare_connection()?;
    stop_runtime(&settings)
}

fn stop_runtime(settings: &Settings) -> Result<()> {
    // A replacement backend must not acquire this socket between the lock and shutdown RPCs.
    let startup = private_lock(&sidecar(&settings.control_socket, ".startup.lock"))?;
    if !try_lock(&startup)? {
        return Err("Runtime startup or shutdown is in progress. Retry after it completes.".into());
    }
    let generation = lifecycle::begin_stop(settings)?;
    if lifecycle::stop_disconnected(settings, &generation)? {
        return Ok(());
    }
    let error = match crate::remote_control::request(&settings.control_socket, "lock", None, &[], None) {
        Ok(_) => match crate::remote_control::request(&settings.control_socket, "shutdown-runtime", None, &[], None) {
            Ok(_) => {
                lifecycle::stopped(settings, &generation)?;
                // The supervisor still shuts the VM down and exits after its
                // reply. Say stopped once it has: a status or start right after
                // then finds it stopped, not "Runtime is stopping".
                let deadline = Instant::now() + Duration::from_secs(30);
                while lifecycle::running(settings)? {
                    if Instant::now() >= deadline {
                        return Err("Oblivion is still stopping. Run oblivion status in a minute; if it still says stopping, run oblivion runtime recover.".into());
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                return Ok(());
            }
            Err(error) => error,
        },
        Err(error) => error,
    };
    let disconnected = error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::UnexpectedEof)
    });
    if disconnected {
        // Idle shutdown can close the relay before even the lock reply. EOF
        // alone proves nothing; the same owned generation must fully exit.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if lifecycle::stop_disconnected(settings, &generation)? {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Err(format!("Runtime stop could not be verified ({error}). Admission remains blocked; retry oblivion runtime stop, then oblivion runtime recover.").into())
}

pub fn supervise(generation: &str) -> Result<()> {
    let settings = prepare_connection()?;
    lifecycle::supervise(&settings, generation)
}

pub fn from_manager() -> bool {
    lifecycle::from_manager()
}

pub fn release_owner() -> Result<()> {
    lifecycle::release()
}

pub struct ManagerHandoff(lifecycle::Handoff);

impl ManagerHandoff {
    pub fn prepare(command: &mut Command) -> Result<Self> {
        let settings = prepare_connection()?;
        Ok(Self(lifecycle::Handoff::new(&settings, command)?))
    }

    pub fn bind(&mut self, child: &std::process::Child) -> Result<()> {
        self.0.bind(child)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path =
                PathBuf::from("/tmp").join(format!("oblivion-runtime-{}", random_id().unwrap()));
            private_directory(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn the_runtime_disk_only_grows_and_stays_sparse() {
        use std::os::unix::fs::FileExt;
        let root = std::env::temp_dir().join(format!("ob-grow-{}", random_id().unwrap()));
        private_directory(&root).unwrap();
        let disk = root.join("storage.raw");
        let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&disk).unwrap();
        file.set_len(16 * GIB).unwrap();
        file.write_all_at(b"OBLIVION-RUNTIME-1\n", 0).unwrap();
        drop(file);
        for (gib, current) in [(16, 16), (8, 16)] {
            assert_eq!(
                enlarge_disk(&disk, gib * GIB).unwrap_err().to_string(),
                format!("The runtime disk is already {current} GiB. Choose a larger size.")
            );
        }
        enlarge_disk(&disk, 50 * GIB).unwrap();
        let metadata = fs::metadata(&disk).unwrap();
        assert_eq!(metadata.len(), 50 * GIB);
        assert!(metadata.blocks() * 512 < GIB, "the new length is not written");
        let mut head = [0u8; 19];
        fs::File::open(&disk).unwrap().read_exact_at(&mut head, 0).unwrap();
        assert_eq!(&head, b"OBLIVION-RUNTIME-1\n");
        // A disk the host can never hold says how much it has.
        let free = enlarge_disk(&disk, 15 * 1024 * GIB).unwrap();
        assert!(free.is_some_and(|free| free < 15 * 1024 * GIB));
        // Another person's file, a link or a readable file is not the disk.
        fs::set_permissions(&disk, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            enlarge_disk(&disk, 16 * 1024 * GIB).unwrap_err().to_string(),
            "runtime_storage_identity_changed"
        );
        let link = root.join("link.raw");
        std::os::unix::fs::symlink(&disk, &link).unwrap();
        assert!(enlarge_disk(&link, 16 * 1024 * GIB).is_err());
        assert_eq!(fs::metadata(&disk).unwrap().len(), 15 * 1024 * GIB);
        fs::remove_dir_all(&root).unwrap();
    }

    pub(super) fn settings(root: &Path) -> Settings {
        let identity = "00112233445566778899aabbccddeeff";
        Settings {
            version: 1,
            backend: backend().into(),
            bundle: Binding {
                bundle_id: "aa".repeat(32),
                source_sha256: "bb".repeat(32),
                boot: ["runtime/controller.iso", "runtime/kernel", "runtime/initrd"].map(|path| {
                    desktop_bundle::File {
                        path: path.into(),
                        sha256: "cc".repeat(32),
                        bytes: 1,
                        executable: false,
                    }
                }),
            },
            runtime_id: identity.into(),
            kernel: root.join("kernel"),
            initrd: root.join("initrd"),
            command_line: format!(
                "boot=live console=hvc0 oblivion.runtime=1 oblivion.runtime-backend={} oblivion.runtime-id={identity}",
                backend()
            ),
            disks: [
                Disk {
                    path: root.join("image.iso"),
                    read_only: true,
                },
                Disk {
                    path: root.join("storage.raw"),
                    read_only: false,
                },
            ],
            cpu_count: 4,
            memory_mi_b: 6144,
            control_socket: root.join("runtime.sock"),
            control_port: 4050,
            network: true,
            serial_stdio: false,
            guest_cid: if backend() == "qemu-kvm" {
                Some(45032)
            } else {
                None
            },
        }
    }

    #[cfg(target_os = "macos")]
    fn excluded_from_backup(path: &Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut value = [0u8; 256];
        let length = unsafe {
            libc::getxattr(
                path.as_ptr(),
                BACKUP_EXCLUSION.as_ptr().cast(),
                value.as_mut_ptr().cast(),
                value.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        usize::try_from(length).is_ok_and(|length| &value[..length] == BACKUP_EXCLUSION_VALUE)
    }

    #[test]
    fn plain_swap_gets_a_warning_unless_memory_is_locked_and_safe_swap_gets_none() {
        use serde_json::json;
        let warning = |memory: serde_json::Value| memory_warning(&memory);
        assert!(warning(json!({"locked":false,"swap":"unencrypted"})).unwrap().contains("can be written there"));
        assert!(warning(json!({"locked":true,"swap":"unencrypted"})).unwrap().contains("hibernat"));
        assert!(warning(json!({"locked":false,"swap":"unknown"})).unwrap().contains("cannot tell"));
        for quiet in [
            json!({"locked":true,"swap":"unknown"}),
            json!({"locked":false,"swap":"encrypted"}),
            json!({"locked":false,"swap":"ram"}),
            json!({"locked":false,"swap":"none"}),
            serde_json::Value::Null,
        ] {
            assert!(warning(quiet).is_none());
        }
    }

    #[test]
    fn the_client_disk_follows_the_runtime_disks_only_when_its_image_is_ready() {
        let fixture = Fixture::new();
        let settings = settings(&fixture.0);
        let disks =
            |clients: Option<&Path>| projection(&settings, clients).unwrap()["disks"].clone();
        assert_eq!(disks(None), serde_json::to_value(&settings.disks).unwrap());
        let image = fixture.0.join("clients/claude.img");
        let mut expected = serde_json::to_value(&settings.disks).unwrap();
        expected.as_array_mut().unwrap().push(
            serde_json::json!({"path": image, "readOnly": true, "identifier": "oblivion-clients"}),
        );
        assert_eq!(disks(Some(&image)), expected);
        assert!(projection(&settings, None).unwrap().get("bundle").is_none());
        // No image downloaded in this fixture: vm.json keeps the two runtime disks.
        write_projection(&fixture.0, &settings).unwrap();
        let written: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.0.join("vm.json")).unwrap()).unwrap();
        assert_eq!(written["disks"].as_array().unwrap().len(), 2);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn the_safe_store_gets_the_sticky_time_machine_exclusion_without_following_links() {
        let fixture = Fixture::new();
        let disk = fixture.0.join("storage.raw");
        fs::write(&disk, b"encrypted store sentinel").unwrap();
        assert!(!excluded_from_backup(&disk));
        exclude_from_backup(&disk).unwrap();
        assert!(excluded_from_backup(&disk));
        exclude_from_backup(&disk).unwrap();
        assert!(excluded_from_backup(&disk));
        assert_eq!(fs::read(&disk).unwrap(), b"encrypted store sentinel");

        // Byte for byte what tmutil writes, where tmutil can run here.
        let reference = fixture.0.join("reference");
        fs::write(&reference, b"").unwrap();
        if Command::new("/usr/bin/tmutil")
            .arg("addexclusion")
            .arg(&reference)
            .output()
            .is_ok_and(|output| output.status.success())
        {
            assert!(excluded_from_backup(&reference));
        }

        let target = fixture.0.join("elsewhere");
        fs::write(&target, b"").unwrap();
        let link = fixture.0.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let _ = exclude_from_backup(&link);
        assert!(!excluded_from_backup(&target));
    }

    #[test]
    fn a_stopped_installation_moves_into_the_folder_spotlight_skips() {
        let fixture = Fixture::new();
        let earlier = fixture.0.join("Oblivion");
        let current = fixture.0.join("Oblivion.noindex");
        move_runtime(&earlier, &current).unwrap();
        assert!(!earlier.exists() && !current.exists());

        let boot = format!("boot-{}", "11".repeat(16));
        private_directory(&earlier.join(&boot)).unwrap();
        let mut installed = settings(&earlier.join(&boot));
        installed.control_socket = fixture.0.join("sockets/runtime.sock");
        write_settings(&earlier, &installed).unwrap();
        fs::write(
            &installed.disks[1].path,
            b"synthetic encrypted data sentinel",
        )
        .unwrap();
        exclude_from_backup(&installed.disks[1].path).unwrap();

        // A running runtime keeps its folder until a later start.
        private_directory(&fixture.0.join("sockets")).unwrap();
        let running = private_lock(&sidecar(&installed.control_socket, ".lock")).unwrap();
        assert!(try_lock(&running).unwrap());
        move_runtime(&earlier, &current).unwrap();
        assert!(earlier.join("runtime.json").exists() && !current.exists());
        drop(running);

        move_runtime(&earlier, &current).unwrap();
        assert!(!earlier.exists());
        let moved = Settings::read(&current.join("runtime.json")).unwrap();
        for path in [
            &moved.kernel,
            &moved.initrd,
            &moved.disks[0].path,
            &moved.disks[1].path,
        ] {
            assert!(path.starts_with(current.join(&boot)), "{path:?}");
        }
        assert_eq!(moved.control_socket, installed.control_socket);
        assert_eq!(
            fs::read(&moved.disks[1].path).unwrap(),
            b"synthetic encrypted data sentinel"
        );
        #[cfg(target_os = "macos")]
        assert!(excluded_from_backup(&moved.disks[1].path));

        // A move interrupted after the rename is completed at the next start.
        write_settings(&current, &installed).unwrap();
        move_runtime(&earlier, &current).unwrap();
        assert_eq!(
            serde_json::to_value(Settings::read(&current.join("runtime.json")).unwrap()).unwrap(),
            serde_json::to_value(&moved).unwrap()
        );
        move_runtime(&earlier, &current).unwrap();
        assert!(!earlier.exists());
    }

    fn installed_fixture() -> (Fixture, DesktopPaths, Settings, String) {
        let fixture = Fixture::new();
        let desktop = DesktopPaths {
            prefix: fixture.0.join("desktop"),
            entry: fixture.0.join("bin/oblivion"),
            manage_entry: true,
            platform: if desktop_bundle::platform() == "unsupported" {
                "linux-x86_64"
            } else {
                desktop_bundle::platform()
            },
        };
        private_directory(&desktop.releases()).unwrap();
        private_directory(desktop.entry.parent().unwrap()).unwrap();
        let mut old = desktop_bundle::tests::Fixture::new();
        old.change_source(&"cd".repeat(32));
        let old_bundle = old.bundle();
        let new = desktop_bundle::tests::Fixture::new();
        let new_bundle = new.bundle();
        let mut current = settings(&fixture.0);
        let original = fixture.0.join(format!("boot-{}", "11".repeat(16)));
        let active = fixture.0.join(format!("boot-{}", "22".repeat(16)));
        for (directory, bundle) in [(&original, &old_bundle), (&active, &new_bundle)] {
            private_directory(directory).unwrap();
            copy_boot(bundle, directory).unwrap();
            write_record(
                directory,
                "boot.json",
                &BootRecord {
                    version: 1,
                    runtime_id: current.runtime_id.clone(),
                    bundle: bundle.binding().unwrap(),
                },
            )
            .unwrap();
        }
        current.bundle = new_bundle.binding().unwrap();
        current.kernel = active.join("kernel");
        current.initrd = active.join("initrd");
        current.disks[0].path = active.join("controller.iso");
        current.disks[1].path = original.join("storage.raw");
        let mut data = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&current.disks[1].path)
            .unwrap();
        data.write_all(b"synthetic encrypted data sentinel")
            .unwrap();
        data.sync_all().unwrap();
        let old_id = old_bundle.id().to_owned();
        let new_id = new_bundle.id().to_owned();
        fs::rename(&old.root, desktop.releases().join(&old_id)).unwrap();
        fs::rename(&new.root, desktop.releases().join(&new_id)).unwrap();
        std::os::unix::fs::symlink(
            desktop.releases().join(new_id).join("bin/oblivion"),
            &desktop.entry,
        )
        .unwrap();
        write_settings(&fixture.0, &current).unwrap();
        bind_desktop(&fixture.0, &desktop).unwrap();
        (fixture, desktop, current, old_id)
    }

    fn mark_atomic_disk(settings: &Settings) {
        let mut disk = OpenOptions::new().write(true).truncate(true).open(&settings.disks[1].path).unwrap();
        writeln!(disk, "OBLIVION-RUNTIME-1\n{}", settings.runtime_id).unwrap();
        disk.set_len(4096).unwrap();
    }

    #[test]
    fn the_runtime_takes_half_of_the_computer_memory_within_fixed_bounds() {
        assert_eq!(runtime_memory(8 * 1024), 6144);
        assert_eq!(runtime_memory(16 * 1024), 8192);
        assert_eq!(runtime_memory(24 * 1024), 16384);
        assert_eq!(runtime_memory(128 * 1024), 16384);
        assert!(physical_memory().unwrap() > 1024);
    }

    #[test]
    fn the_runtime_takes_every_processor_within_fixed_bounds() {
        assert_eq!(runtime_cpus(2), 4);
        assert_eq!(runtime_cpus(8), 8);
        assert_eq!(runtime_cpus(16), 16);
        assert_eq!(runtime_cpus(64), 16);
    }

    #[test]
    fn atomic_resumes_partial_release_cleanup_before_data_deletion() {
        let (fixture, desktop, settings, old) = installed_fixture();
        mark_atomic_disk(&settings);
        // Every started installation has the projection written at launch.
        write_projection(&fixture.0, &settings).unwrap();
        let launcher = desktop.entry.canonicalize().unwrap();
        atomic_locked(&fixture.0, &desktop, &fixture.0, &launcher, |_, _, _| Ok(false)).unwrap();
        assert!(settings.disks[1].path.exists() && launcher.exists());
        assert!(!fixture.0.join("atomic.json").exists());

        let other = desktop.releases().join(old).join("bin/user-file");
        let result = atomic_locked(&fixture.0, &desktop, &fixture.0, &launcher, |_, _, _| {
            fs::write(&other, b"unreviewed")?;
            Ok(true)
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&other).unwrap(), b"unreviewed");
        assert!(settings.disks[1].path.exists() && launcher.exists());
        assert!(atomic_intent(&fixture.0).unwrap().is_some());
        assert!(atomic_locked(&fixture.0, &desktop, &fixture.0, &launcher, |_, _, _| Ok(true)).is_err());
        assert!(settings.disks[1].path.exists());
        fs::remove_file(other).unwrap();
        atomic_locked(&fixture.0, &desktop, &fixture.0, &launcher, |_, _, _| Ok(true)).unwrap();
        assert!(!settings.disks[1].path.exists() && !launcher.exists());
        assert!(!fixture.0.join("atomic.json").exists());
    }

    #[test]
    fn atomic_resumes_after_data_deletion_and_removes_owned_metadata() {
        let (fixture, desktop, settings, _) = installed_fixture();
        mark_atomic_disk(&settings);
        let launcher = desktop.entry.canonicalize().unwrap();
        let result = atomic_locked(&fixture.0, &desktop, &fixture.0, &launcher, |_, _, _| {
            let owner = read_record::<DesktopOwner>(&desktop.prefix.join("installation.json"))?.unwrap();
            write_record(&desktop.prefix, "installation.json", &owner)?;
            Ok(true)
        });
        assert!(result.is_err());
        assert!(!settings.disks[1].path.exists());
        assert!(launcher.exists() && atomic_intent(&fixture.0).unwrap().is_some());
        atomic_locked(&fixture.0, &desktop, &fixture.0, &launcher, |_, _, _| Ok(true)).unwrap();
        assert!(!launcher.exists() && !desktop.prefix.join("installation.json").exists());
        assert!(!fixture.0.join("atomic.json").exists());
    }

    #[test]
    fn atomic_final_receipt_can_be_finished_only_by_matching_installer() {
        let (fixture, desktop, settings, _) = installed_fixture();
        mark_atomic_disk(&settings);
        let launcher = desktop.entry.canonicalize().unwrap();
        let entry = desktop.entry_release().unwrap().unwrap();
        let result = atomic_locked(&fixture.0, &desktop, &fixture.0, &launcher, |_, _, _| {
            let owner = read_record::<DesktopOwner>(&desktop.prefix.join("installation.json"))?.unwrap();
            write_record(&desktop.prefix, "installation.json", &owner)?;
            Ok(true)
        });
        assert!(result.is_err());
        assert!(atomic_intent(&fixture.0).unwrap().unwrap().data_committed);
        assert!(finish_atomic_tail(&fixture.0, &desktop, &entry).is_err());

        // Simulate a process exiting immediately after its final executable
        // unlink, before it removes the manifest, empty directories and receipt.
        fs::remove_file(desktop.prefix.join("installation.json")).unwrap();
        fs::remove_file(&desktop.entry).unwrap();
        fs::remove_file(&launcher).unwrap();
        assert!(finish_atomic_tail(&fixture.0, &desktop, &"f".repeat(64)).is_err());
        finish_atomic_tail(&fixture.0, &desktop, &entry).unwrap();
        assert!(!fixture.0.join("atomic.json").exists());
        assert!(fs::read_dir(desktop.releases()).unwrap().next().is_none());
    }

    #[test]
    fn atomic_rejects_data_directory_symlink_before_confirmation() {
        let (fixture, desktop, settings, _) = installed_fixture();
        mark_atomic_disk(&settings);
        let launcher = desktop.entry.canonicalize().unwrap();
        let data = settings.disks[1].path.parent().unwrap();
        let outside = Fixture::new();
        let moved = outside.0.join("data");
        fs::rename(data, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, data).unwrap();
        let result = atomic_locked(&fixture.0, &desktop, &fixture.0, &launcher, |_, _, _| {
            panic!("unverified directory must be refused before prompting");
        });
        assert!(result.is_err());
        assert!(moved.join("storage.raw").exists());
        assert!(!fixture.0.join("atomic.json").exists());
    }

    #[test]
    fn packaged_launch_waits_for_another_release_check() {
        let (_fixture, desktop, _, _) = installed_fixture();
        let held = desktop.lock_installation(Duration::ZERO).unwrap();
        assert_eq!(
            desktop.lock_installation(Duration::ZERO).err().unwrap().to_string(),
            "desktop_installation_busy",
        );
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
        });
        let acquired = desktop.lock_installation(Duration::from_secs(2));
        release.join().unwrap();
        acquired.unwrap();
    }

    #[test]
    fn packaged_launch_does_not_wait_indefinitely_for_maintenance() {
        let (_fixture, desktop, _, _) = installed_fixture();
        let held = desktop.lock_installation(Duration::ZERO).unwrap();
        let wait = Duration::from_millis(50);
        let started = Instant::now();
        let error = desktop.lock_installation(wait).err().unwrap();
        assert_eq!(error.to_string(), "desktop_installation_busy");
        assert!(started.elapsed() >= wait);
        drop(held);
        assert!(desktop.lock_installation(Duration::ZERO).is_ok());
    }

    #[test]
    fn packaged_enrollment_publishes_private_release_without_claiming_user_command() {
        use std::os::unix::process::CommandExt;

        const CHILD: &str = "OBLIVION_TEST_PACKAGED_ENROLLMENT_UMASK";
        if std::env::var_os(CHILD).is_none() {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "native_runtime::tests::packaged_enrollment_publishes_private_release_without_claiming_user_command",
                ])
                .env(CHILD, "1");
            // A process-wide umask must not affect other tests running in parallel.
            unsafe {
                command.pre_exec(|| {
                    libc::umask(0o002);
                    Ok(())
                });
            }
            let output = command.output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed;"),
                "{stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let fixture = Fixture::new();
        let source = desktop_bundle::tests::Fixture::new();
        let bundle = source.bundle();
        let root = fixture.0.join("runtime");
        let desktop = DesktopPaths {
            prefix: fixture.0.join("desktop"),
            entry: fixture.0.join("user-bin/oblivion"),
            manage_entry: false,
            platform: desktop_bundle::platform(),
        };
        assert!(packaged_current(&root, &desktop, bundle.id(), false).is_err());
        assert!(!root.exists() && !desktop.prefix.exists());
        assert!(
            packaged_current(&root, &desktop, bundle.id(), true)
                .unwrap()
                .is_none()
        );
        let _installation = desktop.lock_installation(Duration::ZERO).unwrap();
        let launcher =
            publish_bundle(&root, &fixture.0.join("sockets"), &desktop, &bundle).unwrap();
        assert_eq!(
            launcher,
            desktop.releases().join(bundle.id()).join("bin/oblivion")
        );
        assert!(!desktop.entry.parent().unwrap().exists());
        assert!(!root.join("update.pending.json").exists());
        let settings = installed_settings(&root).unwrap().unwrap();
        assert!(settings.disks[1].path.is_file());
        assert_eq!(
            packaged_current(&root, &desktop, bundle.id(), true).unwrap(),
            Some(launcher)
        );
    }

    #[test]
    fn packaged_update_keeps_busy_release_and_adopts_new_bundle_only_when_stopped() {
        use std::os::unix::fs::FileExt;

        let (fixture, mut desktop, current, _) = installed_fixture();
        desktop.manage_entry = false;
        fs::remove_file(&desktop.entry).unwrap();
        fs::write(&desktop.entry, b"unrelated user command").unwrap();
        let _installation = desktop.lock_installation(Duration::ZERO).unwrap();
        let mut incoming = desktop_bundle::tests::Fixture::new();
        incoming.change_source(&"ee".repeat(32));
        let incoming = incoming.bundle();
        let active = desktop.releases().join(&current.bundle.bundle_id);
        let runtime_image = active.join("runtime/controller.iso");
        let original = fs::read(&runtime_image).unwrap();
        fs::write(&runtime_image, vec![b'x'; original.len()]).unwrap();
        let before = fs::read(fixture.0.join("runtime.json")).unwrap();
        for suffix in [".startup.lock", ".lock"] {
            let busy = private_lock(&sidecar(&current.control_socket, suffix)).unwrap();
            assert!(try_lock(&busy).unwrap());
            assert_eq!(
                packaged_current(&fixture.0, &desktop, incoming.id(), true).unwrap(),
                Some(active.join("bin/oblivion")),
            );
            assert_eq!(fs::read(fixture.0.join("runtime.json")).unwrap(), before);
            assert!(!desktop.releases().join(incoming.id()).exists());
        }
        fs::write(&runtime_image, original).unwrap();
        let launcher = active.join("bin/oblivion");
        let original = fs::read(&launcher).unwrap();
        fs::write(&launcher, vec![b'x'; original.len()]).unwrap();
        assert!(packaged_current(&fixture.0, &desktop, incoming.id(), false).is_err());
        fs::write(launcher, original).unwrap();

        let backing = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&current.disks[1].path)
            .unwrap();
        backing.write_all_at(b"preserve", 4096).unwrap();
        let inode = backing.metadata().unwrap().ino();
        assert!(
            packaged_current(&fixture.0, &desktop, incoming.id(), true)
                .unwrap()
                .is_none()
        );
        let launcher = publish_bundle(&fixture.0, &fixture.0, &desktop, &incoming).unwrap();
        let next = installed_settings(&fixture.0).unwrap().unwrap();
        assert_eq!(
            launcher,
            desktop.releases().join(incoming.id()).join("bin/oblivion")
        );
        assert_eq!(next.runtime_id, current.runtime_id);
        assert_eq!(next.disks[1].path, current.disks[1].path);
        let retained = fs::File::open(&next.disks[1].path).unwrap();
        assert_eq!(retained.metadata().unwrap().ino(), inode);
        let mut bytes = [0; 8];
        retained.read_exact_at(&mut bytes, 4096).unwrap();
        assert_eq!(&bytes, b"preserve");
        assert_eq!(fs::read(&desktop.entry).unwrap(), b"unrelated user command");
    }

    #[test]
    fn packaged_activation_resumes_retained_candidate_after_apt_replaces_bundle() {
        for committed in [false, true] {
            let (fixture, mut desktop, previous, _) = installed_fixture();
            desktop.manage_entry = false;
            let _installation = desktop.lock_installation(Duration::ZERO).unwrap();
            let mut source = desktop_bundle::tests::Fixture::new();
            source.change_source(&"ee".repeat(32));
            let candidate = publish_release(&desktop, &source.bundle()).unwrap();
            let backing = fs::File::open(&previous.disks[1].path).unwrap();
            let inode = backing.metadata().unwrap().ino();
            let bytes = fs::read(&previous.disks[1].path).unwrap();
            change_bundle(&fixture.0, &fixture.0, &candidate, true, true).unwrap();
            #[cfg(target_os = "macos")]
            assert!(excluded_from_backup(&previous.disks[1].path));
            if !committed {
                write_settings(&fixture.0, &previous).unwrap();
            }

            // APT now supplies a different bundle, and the original package
            // tree is gone. Only the verified private release can resume.
            drop(source);
            let mut replacement = desktop_bundle::tests::Fixture::new();
            replacement.change_source(&"ff".repeat(32));
            let replacement = replacement.bundle();
            let journal_path = fixture.0.join("update.pending.json");
            let journal = fs::read(&journal_path).unwrap();
            let config = fs::read(fixture.0.join("runtime.json")).unwrap();
            let launcher = candidate.root.join("bin/oblivion");
            let original = fs::read(&launcher).unwrap();
            fs::write(&launcher, vec![b'x'; original.len()]).unwrap();
            assert!(resume_packaged(&fixture.0, &fixture.0, &desktop).is_err());
            assert_eq!(fs::read(&journal_path).unwrap(), journal);
            assert_eq!(fs::read(fixture.0.join("runtime.json")).unwrap(), config);
            fs::write(&launcher, original).unwrap();

            assert_eq!(
                resume_packaged(&fixture.0, &fixture.0, &desktop).unwrap(),
                Some(launcher),
            );
            assert!(!journal_path.exists());
            let current = installed_settings(&fixture.0).unwrap().unwrap();
            assert_eq!(current.bundle.bundle_id, candidate.id());
            assert_eq!(current.runtime_id, previous.runtime_id);
            assert_eq!(current.disks[1].path, previous.disks[1].path);
            assert_eq!(fs::metadata(&current.disks[1].path).unwrap().ino(), inode);
            assert_eq!(fs::read(&current.disks[1].path).unwrap(), bytes);
            assert!(!desktop.releases().join(replacement.id()).exists());
            assert!(
                packaged_current(&fixture.0, &desktop, replacement.id(), true)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn collection_removes_only_verified_old_assets_and_preserves_data_current_and_unknown_files() {
        let (fixture, desktop, current, old_id) = installed_fixture();
        let original = current.disks[1].path.parent().unwrap();
        let unknown = fixture.0.join(format!("boot-{}", "33".repeat(16)));
        private_directory(&unknown).unwrap();
        fs::write(unknown.join("personal-document"), b"keep").unwrap();
        let changed = desktop.releases().join("99".repeat(32));
        private_directory(&changed).unwrap();
        fs::write(changed.join("personal-document"), b"keep").unwrap();
        let config = fs::read(fixture.0.join("runtime.json")).unwrap();
        let plan = cleanup_plan(&fixture.0, &desktop, &current, false, None).unwrap();
        assert_eq!((plan.releases, plan.boot_files, plan.retained), (1, 3, 2));
        assert_eq!(
            collected(false, false, 1, 3, 2),
            "Removed 1 software release and 3 boot files that are no longer used. Your encrypted data was kept. 2 entries that Oblivion does not recognize stayed in place."
        );
        assert_eq!(
            collected(true, false, 2, 1, 0),
            "Oblivion was uninstalled: removed 2 software releases and 1 boot file. Your encrypted data was kept; install Oblivion again to use it."
        );
        assert!(collected(true, true, 1, 3, 0).ends_with("run oblivion to set it up again."));
        plan.remove().unwrap();
        assert!(!desktop.releases().join(old_id).exists());
        assert!(
            desktop
                .releases()
                .join(&current.bundle.bundle_id)
                .join("bundle.json")
                .exists()
        );
        assert!(
            current.kernel.is_file() && current.initrd.is_file() && current.disks[0].path.is_file()
        );
        assert!(!original.join("kernel").exists() && original.join("boot.json").is_file());
        assert_eq!(
            fs::read(&current.disks[1].path).unwrap(),
            b"synthetic encrypted data sentinel"
        );
        assert_eq!(fs::read(fixture.0.join("runtime.json")).unwrap(), config);
        assert!(
            unknown.join("personal-document").is_file()
                && changed.join("personal-document").is_file()
        );
    }

    #[test]
    fn collection_preserves_staged_journal_and_its_previous_release() {
        let (fixture, desktop, current, old_id) = installed_fixture();
        write_record(
            &fixture.0,
            "update.pending.json",
            &Pending {
                version: 1,
                previous: Some(old_id.clone()),
                settings: current.clone(),
            },
        )
        .unwrap();
        let journal = fs::read(fixture.0.join("update.pending.json")).unwrap();
        let plan = cleanup_plan(&fixture.0, &desktop, &current, false, None).unwrap();
        assert_eq!(plan.releases, 0);
        plan.remove().unwrap();
        assert_eq!(
            fs::read(fixture.0.join("update.pending.json")).unwrap(),
            journal
        );
        assert!(
            desktop
                .releases()
                .join(old_id)
                .join("bundle.json")
                .is_file()
        );
    }

    #[test]
    fn uninstall_is_stopped_only_and_never_touches_identity_or_encrypted_data() {
        let (fixture, desktop, current, _) = installed_fixture();
        let lock = private_lock(&sidecar(&current.control_socket, ".lock")).unwrap();
        assert!(try_lock(&lock).unwrap());
        assert!(collect_locked(&fixture.0, &desktop, true).is_err());
        assert!(desktop.entry.exists() && current.kernel.exists());
        assert!(!fixture.0.join("uninstalled.json").exists());
        drop(lock);
        let config = fs::read(fixture.0.join("runtime.json")).unwrap();
        collect_locked(&fixture.0, &desktop, true).unwrap();
        assert!(fs::symlink_metadata(&desktop.entry).is_err());
        assert!(!current.kernel.exists());
        assert_eq!(fs::read_dir(desktop.releases()).unwrap().count(), 0);
        assert_eq!(
            fs::read(&current.disks[1].path).unwrap(),
            b"synthetic encrypted data sentinel"
        );
        assert_eq!(fs::read(fixture.0.join("runtime.json")).unwrap(), config);
        assert!(uninstalled(&fixture.0, &current).unwrap());
        collect_locked(&fixture.0, &desktop, true).unwrap();
        assert_eq!(
            fs::read(&current.disks[1].path).unwrap(),
            b"synthetic encrypted data sentinel"
        );
    }

    #[test]
    fn uninstall_refuses_foreign_command_modified_release_and_unfinished_update() {
        let (fixture, desktop, current, _) = installed_fixture();
        write_record(
            &fixture.0,
            "update.pending.json",
            &Pending {
                version: 1,
                previous: None,
                settings: current.clone(),
            },
        )
        .unwrap();
        assert!(collect_locked(&fixture.0, &desktop, true).is_err());
        assert!(desktop.entry.exists() && !fixture.0.join("uninstalled.json").exists());
        fs::remove_file(fixture.0.join("update.pending.json")).unwrap();
        fs::remove_file(&desktop.entry).unwrap();
        std::os::unix::fs::symlink(fixture.0.join("unrelated"), &desktop.entry).unwrap();
        assert!(collect_locked(&fixture.0, &desktop, true).is_err());
        assert!(!fixture.0.join("uninstalled.json").exists());
        fs::remove_file(&desktop.entry).unwrap();
        let release = desktop.releases().join(&current.bundle.bundle_id);
        std::os::unix::fs::symlink(release.join("bin/oblivion"), &desktop.entry).unwrap();
        fs::write(release.join("bin/oblivion-vm"), b"modified helper").unwrap();
        assert!(collect_locked(&fixture.0, &desktop, true).is_err());
        assert!(desktop.entry.exists() && current.kernel.exists());
        assert!(!fixture.0.join("uninstalled.json").exists());
    }

    #[test]
    fn uninstall_receipt_reinstall_preserves_disk_and_rejects_another_identity() {
        let (fixture, desktop, previous, _) = installed_fixture();
        collect_locked(&fixture.0, &desktop, true).unwrap();
        let source = desktop_bundle::tests::Fixture::new();
        let bundle = source.bundle();
        let assets = fixture.0.join(format!("boot-{}", "44".repeat(16)));
        private_directory(&assets).unwrap();
        copy_boot(&bundle, &assets).unwrap();
        let mut next = previous.clone();
        next.bundle = bundle.binding().unwrap();
        next.kernel = assets.join("kernel");
        next.initrd = assets.join("initrd");
        next.disks[0].path = assets.join("controller.iso");
        write_record(
            &fixture.0,
            "update.pending.json",
            &Pending {
                version: 1,
                previous: Some(previous.bundle.bundle_id.clone()),
                settings: next.clone(),
            },
        )
        .unwrap();
        assert!(commit_pending(&fixture.0, &bundle).unwrap());
        let mut wrong = next.clone();
        wrong.runtime_id = "ee".repeat(16);
        assert!(clear_uninstalled(&fixture.0, &wrong).is_err());
        assert!(uninstalled(&fixture.0, &next).unwrap());
        clear_uninstalled(&fixture.0, &next).unwrap();
        assert!(!uninstalled(&fixture.0, &next).unwrap());
        assert_eq!(next.disks[1].path, previous.disks[1].path);
        assert_eq!(next.runtime_id, previous.runtime_id);
        assert_eq!(next.guest_cid, previous.guest_cid);
        assert_eq!(
            fs::read(&next.disks[1].path).unwrap(),
            b"synthetic encrypted data sentinel"
        );
        finish_activation(&fixture.0, &bundle).unwrap();
        assert!(pending(&fixture.0).unwrap().is_none());
    }

    #[test]
    fn shared_desktop_prefix_cannot_collect_another_runtime_or_changed_identity() {
        let (fixture, desktop, current, _) = installed_fixture();
        let other = Fixture::new();
        let mut impostor = current.clone();
        impostor.runtime_id = "dd".repeat(16);
        impostor.command_line = impostor
            .command_line
            .replace(&current.runtime_id, &impostor.runtime_id);
        write_settings(&other.0, &impostor).unwrap();
        assert!(collect_locked(&other.0, &desktop, true).is_err());
        assert!(collect_locked(&other.0, &desktop, false).is_err());
        assert!(bind_desktop(&other.0, &desktop).is_err());
        assert!(desktop.entry.exists() && current.kernel.is_file());
        assert!(!other.0.join("uninstalled.json").exists());
        write_settings(&fixture.0, &impostor).unwrap();
        assert!(collect_locked(&fixture.0, &desktop, true).is_err());
        assert!(desktop.entry.exists() && current.disks[1].path.is_file());
    }

    #[test]
    fn preparing_install_is_bound_to_directory_but_cannot_authorize_collection() {
        let (fixture, desktop, current, _) = installed_fixture();
        write_record(
            &desktop.prefix,
            "installation.json",
            &DesktopOwner {
                version: 1,
                runtime_directory: fixture.0.clone(),
                identity: DesktopIdentity::Preparing,
            },
        )
        .unwrap();
        assert!(desktop_owner(&fixture.0, &desktop, Some(&current), true).unwrap());
        assert!(collect_locked(&fixture.0, &desktop, true).is_err());
        assert!(desktop.entry.exists() && current.kernel.is_file());
        let other = Fixture::new();
        assert!(desktop_owner(&other.0, &desktop, None, true).is_err());
        bind_desktop(&fixture.0, &desktop).unwrap();
        assert!(desktop_owner(&fixture.0, &desktop, Some(&current), false).unwrap());
    }

    #[test]
    fn first_install_reservation_is_retryable_and_cannot_adopt_another_prefix() {
        let fixture = Fixture::new();
        let desktop = DesktopPaths {
            prefix: fixture.0.join("desktop"),
            entry: fixture.0.join("bin/oblivion"),
            manage_entry: true,
            platform: "linux-x86_64",
        };
        private_directory(&desktop.prefix).unwrap();
        reserve_desktop(&fixture.0, &desktop).unwrap();
        private_directory(&desktop.releases().join("aa".repeat(32))).unwrap();
        reserve_desktop(&fixture.0, &desktop).unwrap();
        let other = Fixture::new();
        assert!(reserve_desktop(&other.0, &desktop).is_err());
        assert!(fs::read_dir(desktop.releases()).unwrap().next().is_some());
        let current = settings(&fixture.0);
        write_settings(&fixture.0, &current).unwrap();
        bind_desktop(&fixture.0, &desktop).unwrap();
        assert!(desktop_owner(&fixture.0, &desktop, Some(&current), false).unwrap());
        fs::remove_file(desktop.prefix.join("installation.json")).unwrap();
        assert!(reserve_desktop(&fixture.0, &desktop).is_err());
    }

    #[test]
    fn runtime_deploy_allows_a_separate_prefix_without_losing_local_entry_protection() {
        let (fixture, desktop, current, old_id) = installed_fixture();
        let old_entry = desktop.releases().join(&old_id).join("bin/oblivion");
        fs::remove_file(&desktop.entry).unwrap();
        std::os::unix::fs::symlink(&old_entry, &desktop.entry).unwrap();

        let separate = Fixture::new();
        let separate_desktop = DesktopPaths {
            prefix: separate.0.join("desktop"),
            entry: desktop.entry.clone(),
            manage_entry: true,
            platform: desktop.platform,
        };
        private_directory(&separate_desktop.prefix).unwrap();
        assert!(reserve_desktop(&separate.0, &separate_desktop).is_err());
        assert!(!separate_desktop.prefix.join("installation.json").exists());

        assert!(!separate_desktop.can_ignore_entry_for_deploy(&fixture.0).unwrap());
        assert!(separate_desktop.can_ignore_entry_for_deploy(&separate.0).unwrap());
        let separate_desktop = DesktopPaths {
            manage_entry: false,
            ..separate_desktop
        };
        reserve_desktop(&separate.0, &separate_desktop).unwrap();
        assert_eq!(fs::read_link(&desktop.entry).unwrap(), old_entry);

        assert!(!desktop.can_ignore_entry_for_deploy(&fixture.0).unwrap());
        assert_eq!(desktop.entry_release().unwrap(), Some(old_id.clone()));
        let plan = cleanup_plan(&fixture.0, &desktop, &current, false, None).unwrap();
        assert!(!plan.release_ids.contains(&old_id));
    }

    #[test]
    fn collection_retains_tampered_boot_and_refuses_aliased_data_or_changed_current_layout() {
        let (fixture, desktop, current, _) = installed_fixture();
        let old = current.disks[1].path.parent().unwrap().join("kernel");
        fs::set_permissions(&old, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&old, b"changed old kernel").unwrap();
        let plan = cleanup_plan(&fixture.0, &desktop, &current, false, None).unwrap();
        assert_eq!(plan.retained, 1);
        assert_eq!(plan.boot_files, 0);
        let mut changed = current.clone();
        changed.initrd = old;
        assert!(cleanup_plan(&fixture.0, &desktop, &changed, false, None).is_err());
        fs::hard_link(&current.disks[1].path, fixture.0.join("raw-alias")).unwrap();
        assert!(cleanup_plan(&fixture.0, &desktop, &current, false, None).is_err());
        assert!(desktop.entry.exists() && current.kernel.is_file());
    }
    #[test]
    fn installation_profile_is_explicit_and_exact() {
        assert!(matches!(
            installation(br#"{"version":1,"mode":"live-launcher"}"#),
            Ok(Mode::Live)
        ));
        for invalid in [
            br#"{"version":0,"mode":"live-launcher"}"#.as_slice(),
            br#"{"version":1,"mode":"controller-runtime"}"#.as_slice(),
            br#"{"version":1,"mode":"desktop"}"#.as_slice(),
            br#"{"version":1,"mode":"live-launcher","fallback":true}"#.as_slice(),
            br#"{"mode":"live-launcher"}"#.as_slice(),
        ] {
            assert!(installation(invalid).is_err());
        }
        assert!(installation(&[b' '; 1025]).is_err());
    }
    #[test]
    fn current_platform_schema_roundtrips_and_rejects_wrong_backend() {
        let fixture = Fixture::new();
        let mut value = settings(&fixture.0);
        write_settings(&fixture.0, &value).unwrap();
        let loaded = Settings::read(&fixture.0.join("runtime.json")).unwrap();
        assert_eq!(loaded.backend, backend());
        assert_eq!(loaded.runtime_id, value.runtime_id);
        assert_eq!(loaded.guest_cid, value.guest_cid);
        value.backend = "other-platform".into();
        assert!(value.validate().is_err());
        value.backend = backend().into();
        value
            .command_line
            .push_str(" oblivion.runtime-backend=other-platform");
        assert!(value.validate().is_err());
        value.command_line = loaded.command_line;
        value.runtime_id.make_ascii_uppercase();
        assert!(value.validate().is_err());
    }
    #[test]
    fn settings_are_private_bounded_regular_and_single_link() {
        let fixture = Fixture::new();
        let path = fixture.0.join("runtime.json");
        let value = settings(&fixture.0);
        write_settings(&fixture.0, &value).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Settings::read(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&path, fixture.0.join("another-link")).unwrap();
        assert!(Settings::read(&path).is_err());
        fs::remove_file(fixture.0.join("another-link")).unwrap();
        fs::write(&path, vec![b' '; 65537]).unwrap();
        assert!(Settings::read(&path).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(fixture.0.join("missing"), &path).unwrap();
        assert!(Settings::read(&path).is_err());
    }
    #[test]
    fn replacement_preserves_runtime_identity_storage_and_cid() {
        let fixture = Fixture::new();
        let mut value = settings(&fixture.0);
        write_settings(&fixture.0, &value).unwrap();
        let first = Settings::read(&fixture.0.join("runtime.json")).unwrap();
        value.kernel = fixture.0.join("next-kernel");
        value.initrd = fixture.0.join("next-initrd");
        value.disks[0].path = fixture.0.join("next.iso");
        write_settings(&fixture.0, &value).unwrap();
        let next = Settings::read(&fixture.0.join("runtime.json")).unwrap();
        assert_eq!(next.kernel, value.kernel);
        assert_eq!(next.runtime_id, first.runtime_id);
        assert_eq!(next.disks[1].path, first.disks[1].path);
        assert_eq!(next.guest_cid, first.guest_cid);
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    }
    #[test]
    fn election_lock_rejects_a_second_owner_and_hard_links() {
        let fixture = Fixture::new();
        let path = fixture.0.join("runtime.lock");
        let first = private_lock(&path).unwrap();
        assert!(try_lock(&first).unwrap());
        // A child before exec can still hold a reference to the same flock.
        let inherited = first.0.try_clone().unwrap();
        let next = private_lock(&path).unwrap();
        assert!(!try_lock(&next).unwrap());
        drop(first);
        assert!(try_lock(&next).unwrap());
        drop(inherited);
        fs::hard_link(&path, fixture.0.join("another-lock")).unwrap();
        assert!(private_lock(&path).is_err());
    }
    #[test]
    fn recovery_refuses_any_live_listener_before_removing_stale_sockets() {
        let fixture = Fixture::new();
        let stale = fixture.0.join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o600)).unwrap();
        let active = fixture.0.join("active.sock");
        let listener = UnixListener::bind(&active).unwrap();
        fs::set_permissions(&active, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(recover_sockets(&[stale.clone(), active.clone()], Duration::ZERO).is_err());
        assert!(stale.exists());
        drop(listener);
        recover_sockets(&[stale.clone(), active.clone()], Duration::ZERO).unwrap();
        assert!(!stale.exists() && !active.exists());
        fs::write(&stale, b"not a socket").unwrap();
        assert!(recover_sockets(&[stale.clone()], Duration::ZERO).is_err());
        assert!(stale.exists());
    }

    #[test]
    fn explicit_recovery_leaves_all_endpoints_when_the_wait_expires() {
        let fixture = Fixture::new();
        let stale = fixture.0.join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o600)).unwrap();
        let active = fixture.0.join("active.sock");
        let _listener = UnixListener::bind(&active).unwrap();
        fs::set_permissions(&active, fs::Permissions::from_mode(0o600)).unwrap();
        let wait = Duration::from_millis(75);
        let started = Instant::now();
        let error = recover_sockets(&[stale.clone(), active.clone()], wait).unwrap_err();
        assert!(error.is::<RecoverySocketBusy>());
        assert!(started.elapsed() >= wait);
        assert!(stale.exists() && active.exists());
    }

    #[test]
    fn explicit_recovery_waits_for_an_endpoint_to_close_before_unlinking() {
        let fixture = Fixture::new();
        let stale = fixture.0.join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o600)).unwrap();
        let closing = fixture.0.join("closing.sock");
        let listener = UnixListener::bind(&closing).unwrap();
        fs::set_permissions(&closing, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let observed_stale = stale.clone();
        let probe = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match listener.accept() {
                    Ok(_) => {
                        assert!(observed_stale.exists(), "must not remove any path while a listener remains");
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("expected a probe of the closing listener: {error}"),
                }
            }
        });
        recover_sockets(&[stale.clone(), closing.clone()], Duration::from_secs(2)).unwrap();
        probe.join().unwrap();
        assert!(!stale.exists() && !closing.exists());
    }

    #[test]
    fn interrupted_bundle_activation_preserves_storage_identity_and_rejects_changed_boot() {
        let fixture = Fixture::new();
        let source = desktop_bundle::tests::Fixture::new();
        let bundle = source.bundle();
        let assets = fixture.0.join("next");
        fs::create_dir(&assets).unwrap();
        fs::set_permissions(&assets, fs::Permissions::from_mode(0o700)).unwrap();
        copy_boot(&bundle, &assets).unwrap();
        let previous = settings(&fixture.0);
        fs::write(
            &previous.disks[1].path,
            b"synthetic encrypted data sentinel",
        )
        .unwrap();
        write_settings(&fixture.0, &previous).unwrap();
        let mut next = previous.clone();
        next.bundle = bundle.binding().unwrap();
        next.kernel = assets.join("kernel");
        next.initrd = assets.join("initrd");
        next.disks[0].path = assets.join("controller.iso");
        let transaction = Pending {
            version: 1,
            previous: Some(previous.bundle.bundle_id.clone()),
            settings: next,
        };
        write_record(&fixture.0, "update.pending.json", &transaction).unwrap();
        assert!(commit_pending(&fixture.0, &bundle).unwrap());
        let current = Settings::read(&fixture.0.join("runtime.json")).unwrap();
        assert_eq!(current.runtime_id, previous.runtime_id);
        assert_eq!(current.disks[1].path, previous.disks[1].path);
        assert_eq!(current.guest_cid, previous.guest_cid);
        assert_eq!(
            fs::read(&current.disks[1].path).unwrap(),
            b"synthetic encrypted data sentinel"
        );
        assert!(commit_pending(&fixture.0, &bundle).unwrap());
        fs::set_permissions(&current.kernel, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&current.kernel, b"modified fixture").unwrap();
        assert!(commit_pending(&fixture.0, &bundle).is_err());
        assert_eq!(
            fs::read(&current.disks[1].path).unwrap(),
            b"synthetic encrypted data sentinel"
        );
    }

    #[test]
    fn update_journal_never_rebinds_an_existing_persistence_disk() {
        let fixture = Fixture::new();
        let source = desktop_bundle::tests::Fixture::new();
        let bundle = source.bundle();
        let previous = settings(&fixture.0);
        write_settings(&fixture.0, &previous).unwrap();
        let mut next = previous.clone();
        next.bundle = bundle.binding().unwrap();
        next.disks[1].path = fixture.0.join("replacement.raw");
        write_record(
            &fixture.0,
            "update.pending.json",
            &Pending {
                version: 1,
                previous: Some(previous.bundle.bundle_id.clone()),
                settings: next,
            },
        )
        .unwrap();
        assert!(commit_pending(&fixture.0, &bundle).is_err());
        assert_eq!(
            Settings::read(&fixture.0.join("runtime.json"))
                .unwrap()
                .disks[1]
                .path,
            previous.disks[1].path
        );
        let mut prior = serde_json::to_value(&previous).unwrap();
        prior.as_object_mut().unwrap().remove("bundle");
        assert!(serde_json::from_value::<Settings>(prior).is_err());
    }

    #[test]
    fn a_stopped_runtime_reads_its_storage_as_its_next_start_would() {
        let fixture = Fixture::new();
        let path = fixture.0.join("storage.raw");
        // Storage that cannot be read proves nothing: the runtime is started
        // and asked.
        assert_eq!(stopped_storage(&path), None);
        // Before the first start the storage holds only the marker.
        let mut disk = vec![0u8; 24 * 4096];
        disk[..19].copy_from_slice(b"OBLIVION-RUNTIME-1\n");
        fs::write(&path, &disk).unwrap();
        assert_eq!(stopped_storage(&path), Some(Stopped::NoArchive));
        // A clean ext4 file system, as a runtime that stopped normally leaves
        // it: 4 KiB blocks, inode table at block 8, root directory at block
        // 20. The probe itself is tested in oblivion-wire.
        fn put(disk: &mut [u8], at: usize, bytes: &[u8]) {
            disk[at..at + bytes.len()].copy_from_slice(bytes);
        }
        for (at, value) in [
            (0x0, 16u32),
            (0x4, 24),
            (0x18, 2),
            (0x28, 16),
            (0x4c, 1),
            (0x60, 0x42),
        ] {
            put(&mut disk, 1024 + at, &value.to_le_bytes());
        }
        put(&mut disk, 1024 + 0x38, &[0x53, 0xef, 1, 0]);
        put(&mut disk, 1024 + 0x58, &256u16.to_le_bytes());
        put(&mut disk, 1024 + 0x78, b"OBLIVION-RUNTIME");
        put(&mut disk, 4096 + 0x8, &8u32.to_le_bytes());
        let inode = 8 * 4096 + 256;
        put(&mut disk, inode, &0x41edu16.to_le_bytes());
        put(&mut disk, inode + 0x4, &4096u32.to_le_bytes());
        put(&mut disk, inode + 0x20, &0x80000u32.to_le_bytes());
        // An extent header with one leaf: directory block 0 at block 20.
        let header = [0x0a, 0xf3, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0];
        let leaf = [0, 0, 0, 0, 1, 0, 0, 0, 20, 0, 0, 0];
        put(&mut disk, inode + 0x28, &header);
        put(&mut disk, inode + 0x34, &leaf);
        // ".", then ".." or the archive spanning the rest of the block.
        let directory = |disk: &mut [u8], last: &[u8], inode: u32, kind: u8| {
            let at = 20 * 4096;
            put(disk, at, &[2, 0, 0, 0, 12, 0, 1, 2, b'.', 0, 0, 0]);
            put(disk, at + 12, &inode.to_le_bytes());
            put(disk, at + 16, &(4096u16 - 12).to_le_bytes());
            put(disk, at + 18, &[last.len() as u8, kind]);
            put(disk, at + 20, last);
        };
        directory(&mut disk, b"..", 2, 2);
        fs::write(&path, &disk).unwrap();
        assert_eq!(stopped_storage(&path), Some(Stopped::NoArchive));
        directory(&mut disk, b"general.luks.pending", 12, 1);
        fs::write(&path, &disk).unwrap();
        assert_eq!(stopped_storage(&path), Some(Stopped::NoArchive));
        directory(&mut disk, b"general.luks", 12, 1);
        fs::write(&path, &disk).unwrap();
        assert_eq!(stopped_storage(&path), Some(Stopped::Locked));
        let changed = |change: &dyn Fn(&mut [u8])| {
            let mut changed = disk.clone();
            change(&mut changed);
            fs::write(&path, &changed).unwrap();
            stopped_storage(&path)
        };
        // M-104: a runtime killed while its storage was open for writing
        // leaves it unclean, and its next start requires a repair.
        let (repair, locked) = (Some(Stopped::NeedsRepair), Some(Stopped::Locked));
        assert_eq!(changed(&|disk| disk[1024 + 0x3a] = 0), repair);
        assert_eq!(changed(&|disk| disk[1024 + 0x3a] = 3), repair);
        assert_eq!(changed(&|disk| disk[1024 + 0x60] |= 0x4), repair);
        assert_eq!(changed(&|disk| disk[1024 + 0x66] |= 0x1), repair);
        assert_eq!(changed(&|disk| disk[1024 + 0xe8] = 1), repair);
        // L-501: a start refused for what a killed runtime left names
        // oblivion runtime recover first, then this repair.
        let refused = || stopped_unexpectedly(&settings(&fixture.0));
        assert_eq!(refused(), oblivion_cli::controller::RECOVER_THEN_REPAIR);
        // Other features say nothing about a repair.
        assert_eq!(changed(&|disk| disk[1024 + 0x64] |= 0x1), locked);
        // Another filesystem is not this runtime's storage.
        let other = changed(&|disk| disk[1024 + 0x78] = b'X');
        assert_eq!(other, Some(Stopped::NoArchive));
        // A root directory it cannot read, or a link, is asked about.
        assert_eq!(changed(&|disk| disk[inode + 0x28] = 0), None);
        assert_eq!(changed(&|disk| disk[20 * 4096 + 4] = 6), None);
        fs::write(&path, &disk).unwrap();
        let link = fixture.0.join("storage-link.raw");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(stopped_storage(&link), None);
        assert_eq!(stopped_storage(&path), locked);
        assert_eq!(refused(), oblivion_cli::controller::RECOVER_RUNTIME);
        fs::remove_file(&path).unwrap();
        assert_eq!(refused(), oblivion_cli::controller::RECOVER_RUNTIME);
    }

    /// L-501: oblivion runtime recover comes before the repair, since the
    /// repair starts the runtime; a stopped runtime that needs neither says
    /// what its storage holds instead.
    #[test]
    fn a_stopped_runtime_needs_recover_before_its_repair() {
        use oblivion_cli::controller::Need;
        let need = |recover, storage| StoppedRuntime { storage, recover }.need();
        for storage in [None, Some(Stopped::Locked), Some(Stopped::NoArchive)] {
            assert_eq!(need(false, storage), None);
            assert_eq!(need(true, storage), Some(Need::Recover));
        }
        let repair = Some(Stopped::NeedsRepair);
        assert_eq!(need(false, repair), Some(Need::Repair));
        assert_eq!(need(true, repair), Some(Need::RecoverThenRepair));
    }

    /// L-501: Linux refuses to start beside any socket its backend left,
    /// and oblivion runtime recover removes the same ones. The macOS helper
    /// replaces its own control socket, so it leaves nothing for recover.
    #[test]
    fn only_sockets_a_linux_backend_left_need_recover() {
        let fixture = Fixture::new();
        let socket = fixture.0.join("control.sock");
        let linux = backend() == "qemu-kvm";
        assert_eq!(backend_sockets(&socket).len(), if linux { 4 } else { 1 });
        assert!(!sockets_left(&socket));
        for path in backend_sockets(&socket) {
            // A listener gone without its cleanup leaves its socket.
            drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
            assert_eq!(sockets_left(&socket), linux);
            fs::remove_file(&path).unwrap();
        }
        assert!(!sockets_left(&socket));
    }
}
