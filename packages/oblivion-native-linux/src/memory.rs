//! Keep the controller's RAM, with the keys of open Safes, out of swap.
//!
//! QEMU locks guest RAM only when the account may lock all of QEMU's memory:
//! an unlimited memlock limit or CAP_IPC_LOCK. Debian's default desktop limit
//! is 8 MiB, so there the runtime starts unlocked and the launcher warns when
//! swap is not encrypted. Locking never covers hibernation, which writes all
//! RAM to swap.
use serde::Serialize;
use std::path::Path;

/// Where the host can write memory pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Swap {
    /// No swap is active.
    None,
    /// Only compressed swap in RAM (zram).
    Ram,
    /// Every swap area is on dm-crypt.
    Encrypted,
    /// At least one swap area is on a plain disk.
    Unencrypted,
    /// Oblivion could not tell, for example a swap file on btrfs.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Memory {
    /// QEMU will lock guest RAM as the guest touches it.
    pub locked: bool,
    pub swap: Swap,
}

/// QEMU 10.0 added mem-lock=on-fault: pages are locked when first used, so
/// the controller does not take all its RAM at start.
pub const ON_FAULT: (u32, u32, u32) = (10, 0, 0);

/// QEMU's whole address space counts against the memlock limit, so only an
/// unlimited limit or CAP_IPC_LOCK lets it lock without failing to start.
pub fn lockable(unlimited: bool, ipc_lock: bool, qemu: Option<(u32, u32, u32)>) -> bool {
    (unlimited || ipc_lock) && qemu.is_some_and(|version| version >= ON_FAULT)
}

/// CAP_IPC_LOCK in the effective set of a /proc/PID/status text.
pub fn ipc_lock(status: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        // CAP_IPC_LOCK is capability 14.
        .is_some_and(|capabilities| capabilities & (1 << 14) != 0)
}

/// Classify /proc/swaps. `device` gives the block device behind an entry:
/// the device itself for a partition, the device holding a swap file.
/// `sys` is the root of /sys.
pub fn swap(swaps: &str, sys: &Path, device: impl Fn(&str, bool) -> Option<(u32, u32)>) -> Swap {
    let mut result = Swap::None;
    for line in swaps.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(kind)) = (fields.next(), fields.next()) else {
            continue;
        };
        let found = device(&unescape(name), kind == "partition")
            .map_or(Swap::Unknown, |(major, minor)| backing(&sys.join(format!("dev/block/{major}:{minor}")), 0));
        result = worse(result, found);
    }
    result
}

fn worse(left: Swap, right: Swap) -> Swap {
    let rank = |value| match value {
        Swap::None => 0,
        Swap::Ram => 1,
        Swap::Encrypted => 2,
        Swap::Unknown => 3,
        Swap::Unencrypted => 4,
    };
    if rank(right) > rank(left) { right } else { left }
}

/// A sysfs block device: zram stays in RAM, dm-crypt is encrypted, a device
/// built only on encrypted devices is encrypted, a plain disk is not.
fn backing(directory: &Path, depth: u8) -> Swap {
    if depth > 8 || !directory.join("dev").is_file() {
        return Swap::Unknown;
    }
    let read = |name: &str| std::fs::read_to_string(directory.join(name)).unwrap_or_default();
    if read("uevent").lines().any(|line| line.starts_with("DEVNAME=zram")) {
        return Swap::Ram;
    }
    if read("dm/uuid").starts_with("CRYPT-") {
        return Swap::Encrypted;
    }
    let Ok(slaves) = std::fs::read_dir(directory.join("slaves")) else {
        return Swap::Unencrypted;
    };
    let mut result = None;
    for slave in slaves {
        let found = slave.map_or(Swap::Unknown, |slave| backing(&slave.path(), depth + 1));
        result = Some(result.map_or(found, |current| worse(current, found)));
    }
    result.unwrap_or(Swap::Unencrypted)
}

/// /proc/swaps writes a space as \040 and other bytes in octal.
fn unescape(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let octal = bytes.get(index + 1..index + 4).filter(|digits| bytes[index] == b'\\' && digits.iter().all(|digit| (b'0'..=b'7').contains(digit)));
        match octal {
            Some(digits) => {
                output.push(digits.iter().fold(0u8, |value, digit| value.wrapping_mul(8) + (digit - b'0')));
                index += 4;
            }
            None => {
                output.push(bytes[index]);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

#[cfg(target_os = "linux")]
pub fn probe(qemu: Option<(u32, u32, u32)>) -> Memory {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    let unlimited = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } == 0
        && limit.rlim_max == libc::RLIM_INFINITY;
    let ipc = std::fs::read_to_string("/proc/self/status").is_ok_and(|status| ipc_lock(&status));
    Memory {
        locked: lockable(unlimited, ipc, qemu),
        swap: std::fs::read_to_string("/proc/swaps")
            .map_or(Swap::Unknown, |swaps| swap(&swaps, Path::new("/sys"), device)),
    }
}

/// Let QEMU lock as much as it needs. Only called when `probe` said the hard
/// limit allows it.
#[cfg(target_os = "linux")]
pub fn raise_limit() -> bool {
    let limit = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) == 0 }
}

#[cfg(target_os = "linux")]
fn device(path: &str, partition: bool) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path).ok()?;
    let number = if partition { metadata.rdev() } else { metadata.dev() };
    // The glibc encoding of dev_t.
    let major = ((number >> 32) & 0xffff_f000) | ((number >> 8) & 0xfff);
    let minor = ((number >> 12) & 0xffff_ff00) | (number & 0xff);
    Some((major as u32, minor as u32))
}

#[cfg(test)]
mod tests {
    use super::{Swap, ipc_lock, lockable, swap};
    use std::fs;
    use std::path::{Path, PathBuf};

    struct Sys(PathBuf);
    impl Sys {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "oblivion-sys-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            fs::create_dir_all(path.join("dev/block")).unwrap();
            Self(path)
        }
        /// A block device directory with optional dm uuid, devname and slaves.
        fn device(&self, at: &Path, uuid: Option<&str>, name: &str) -> PathBuf {
            let path = self.0.join(at);
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("dev"), "0:0\n").unwrap();
            fs::write(path.join("uevent"), format!("MAJOR=0\nDEVNAME={name}\n")).unwrap();
            if let Some(uuid) = uuid {
                fs::create_dir_all(path.join("dm")).unwrap();
                fs::write(path.join("dm/uuid"), uuid).unwrap();
            }
            path
        }
    }
    impl Drop for Sys {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const HEADER: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";

    #[test]
    fn swap_is_judged_by_the_device_under_every_area() {
        let sys = Sys::new();
        // A plain partition, dm-crypt, LVM on dm-crypt, LVM on a plain disk, zram.
        sys.device(Path::new("dev/block/8:3"), None, "sda3");
        sys.device(Path::new("dev/block/253:0"), Some("CRYPT-LUKS2-abc-swap"), "dm-0");
        let lvm = sys.device(Path::new("dev/block/253:2"), Some("LVM-xyz"), "dm-2");
        sys.device(&lvm.strip_prefix(&sys.0).unwrap().join("slaves/dm-1"), Some("CRYPT-LUKS2-def-root"), "dm-1");
        let plain = sys.device(Path::new("dev/block/253:3"), Some("LVM-plain"), "dm-3");
        sys.device(&plain.strip_prefix(&sys.0).unwrap().join("slaves/sda2"), None, "sda2");
        sys.device(Path::new("dev/block/252:0"), None, "zram0");
        let numbers = |name: &str, partition: bool| match (name, partition) {
            ("/dev/sda3", true) => Some((8, 3)),
            ("/dev/dm-0", true) => Some((253, 0)),
            ("/swap file", false) => Some((253, 2)),
            ("/dev/dm-3", true) => Some((253, 3)),
            ("/dev/zram0", true) => Some((252, 0)),
            ("/btrfs/swapfile", false) => Some((0, 45)),
            _ => None,
        };
        let entry = |name: &str, kind: &str| format!("{HEADER}{name}\t{kind}\t1024\t0\t-2\n");
        assert_eq!(swap(HEADER, &sys.0, numbers), Swap::None);
        assert_eq!(swap(&entry("/dev/zram0", "partition"), &sys.0, numbers), Swap::Ram);
        assert_eq!(swap(&entry("/dev/dm-0", "partition"), &sys.0, numbers), Swap::Encrypted);
        assert_eq!(swap(&entry("/swap\\040file", "file"), &sys.0, numbers), Swap::Encrypted);
        assert_eq!(swap(&entry("/dev/sda3", "partition"), &sys.0, numbers), Swap::Unencrypted);
        assert_eq!(swap(&entry("/dev/dm-3", "partition"), &sys.0, numbers), Swap::Unencrypted);
        assert_eq!(swap(&entry("/btrfs/swapfile", "file"), &sys.0, numbers), Swap::Unknown);
        assert_eq!(swap(&entry("/missing", "file"), &sys.0, numbers), Swap::Unknown);
        // One plain area is enough to expose memory.
        let mixed = format!("{HEADER}/dev/zram0 partition 1 0 100\n/dev/dm-0 partition 1 0 -2\n/dev/sda3 partition 1 0 -3\n");
        assert_eq!(swap(&mixed, &sys.0, numbers), Swap::Unencrypted);
        let safe = format!("{HEADER}/dev/zram0 partition 1 0 100\n/dev/dm-0 partition 1 0 -2\n");
        assert_eq!(swap(&safe, &sys.0, numbers), Swap::Encrypted);
    }

    #[test]
    fn memory_is_locked_only_when_qemu_can_lock_on_fault_without_failing_to_start() {
        assert!(!lockable(false, false, Some((10, 0, 7))));
        assert!(!lockable(true, false, Some((9, 2, 4))));
        assert!(!lockable(true, false, None));
        assert!(lockable(true, false, Some((10, 0, 0))));
        assert!(lockable(false, true, Some((10, 1, 2))));
        assert!(ipc_lock("Name:\tx\nCapEff:\t0000000000004000\n"));
        assert!(!ipc_lock("Name:\tx\nCapEff:\t0000000000000000\n"));
        assert!(!ipc_lock("Name:\tx\n"));
    }
}
