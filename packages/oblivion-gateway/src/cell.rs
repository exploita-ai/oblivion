use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;

/// Per-cell service identities. Dedicated gateways keep the historical UIDs.
/// Each pooled cell moves every role by a full 1000-UID stride so nftables
/// socket-owner rules can never match another cell's process.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Uids {
    pub tor: u32,
    pub egress: u32,
    pub tools: u32,
    pub web: u32,
    pub rotation: u32,
}

impl Uids {
    pub(crate) const fn dedicated() -> Self {
        Self { tor: 1200, egress: 1201, tools: 1301, web: 1302, rotation: 1303 }
    }

    pub(crate) fn cell(index: u8) -> Self {
        let offset = u32::from(index) * 1000;
        Self {
            tor: 1200 + offset,
            egress: 1201 + offset,
            tools: 1301 + offset,
            web: 1302 + offset,
            rotation: 1303 + offset,
        }
    }
}

/// Where one gateway supervisor executes. `netns` and `cgroup` are set only
/// for pooled cells; the root directory is a fresh tmpfs per cell generation.
#[derive(Clone, Debug)]
pub(crate) struct CellEnv {
    pub cell: Option<u8>,
    pub uids: Uids,
    pub netns: Option<PathBuf>,
    pub cgroup: Option<PathBuf>,
    pub root: Option<PathBuf>,
    pub tor_config: Option<PathBuf>,
    pub tor_data: Option<PathBuf>,
    pub tor_control: Option<PathBuf>,
    pub tor_cookie: Option<PathBuf>,
    pub tor_state: Option<PathBuf>,
}

impl CellEnv {
    pub(crate) fn dedicated() -> Self {
        Self {
            cell: None,
            uids: Uids::dedicated(),
            netns: None,
            cgroup: None,
            root: None,
            tor_config: None,
            tor_data: None,
            tor_control: None,
            tor_cookie: None,
            tor_state: None,
        }
    }

    pub(crate) fn placeholder(index: u8) -> Self {
        Self {
            cell: Some(index),
            uids: Uids::cell(index),
            netns: None,
            cgroup: None,
            root: None,
            tor_config: None,
            tor_data: None,
            tor_control: None,
            tor_cookie: None,
            tor_state: None,
        }
    }

    pub(crate) fn cell(index: u8, netns: PathBuf, cgroup: PathBuf, root: PathBuf) -> Self {
        let tor = root.join("tor");
        Self {
            cell: Some(index),
            uids: Uids::cell(index),
            netns: Some(netns),
            cgroup: Some(cgroup),
            tor_config: Some(tor.join("torrc")),
            tor_data: Some(tor.join("data")),
            tor_control: Some(tor.join("control")),
            tor_cookie: Some(tor.join("control.authcookie")),
            tor_state: Some(tor.join("data").join("state")),
            root: Some(root),
        }
    }
}

/// Duplicate an open network-namespace descriptor for use in a child's
/// pre_exec closure. The descriptor is close-on-exec and kept alive by the
/// closure until exec succeeds or fails.
pub(crate) fn open_netns(env: &CellEnv) -> io::Result<Option<OwnedFd>> {
    let Some(path) = &env.netns else { return Ok(None) };
    let file = File::open(path)?;
    let duplicated = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(unsafe { OwnedFd::from_raw_fd(duplicated) }))
}

pub(crate) fn cgroup_path(env: &CellEnv) -> Option<CString> {
    env.cgroup.as_ref().and_then(|path| {
        let procs = path.join("cgroup.procs");
        CString::new(procs.as_os_str().as_encoded_bytes()).ok()
    })
}

/// Enter the thread's target network namespace and cgroup. Called only from a
/// freshly forked child before credential changes and exec.
pub(crate) unsafe fn enter_namespace_and_cgroup(
    netns: Option<&OwnedFd>,
    cgroup: Option<&CStr>,
) -> io::Result<()> {
    if let Some(fd) = netns {
        if libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if let Some(path) = cgroup {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let pid = libc::getpid() as u32;
        let mut digits = [0u8; 12];
        let mut count = 0usize;
        let mut value = pid;
        if value == 0 {
            digits[0] = b'0';
            count = 1;
        } else {
            while value > 0 {
                digits[count] = b'0' + (value % 10) as u8;
                value /= 10;
                count += 1;
            }
        }
        let mut buffer = [0u8; 12];
        for index in 0..count {
            buffer[index] = digits[count - 1 - index];
        }
        let written = libc::write(fd, buffer.as_ptr().cast(), count);
        libc::close(fd);
        if written != count as isize {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pooled_cells_use_disjoint_identity_strides() {
        let base = Uids::dedicated();
        assert_eq!((base.tor, base.egress, base.tools, base.web, base.rotation), (1200, 1201, 1301, 1302, 1303));
        let mut seen = std::collections::HashSet::new();
        for cell in 0..4u8 {
            let ids = Uids::cell(cell);
            for id in [ids.tor, ids.egress, ids.tools, ids.web, ids.rotation] {
                assert!(seen.insert(id), "duplicate pooled uid {id}");
            }
            assert_eq!(Uids::cell(cell).tor % 1000, 200);
        }
        let one = Uids::cell(1);
        assert_eq!((one.tor, one.egress, one.tools, one.web, one.rotation), (2200, 2201, 2301, 2302, 2303));
    }

    #[test]
    fn pooled_environment_is_rooted_in_its_own_tree() {
        let env = CellEnv::cell(2, PathBuf::from("/proc/9/ns/net"), PathBuf::from("/sys/fs/cgroup/x"), PathBuf::from("/run/oblivion-pool/cells/2"));
        assert_eq!(env.cell, Some(2));
        assert_eq!(env.tor_config.as_deref(), Some(std::path::Path::new("/run/oblivion-pool/cells/2/tor/torrc")));
        assert_eq!(env.tor_data.as_deref(), Some(std::path::Path::new("/run/oblivion-pool/cells/2/tor/data")));
        assert_eq!(env.tor_control.as_deref(), Some(std::path::Path::new("/run/oblivion-pool/cells/2/tor/control")));
        assert_eq!(env.cgroup.as_deref(), Some(std::path::Path::new("/sys/fs/cgroup/x")));
    }
}
