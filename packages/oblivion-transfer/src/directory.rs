use crate::file_identity::FileIdentity;
use crate::{MAX_ENTRIES, invalid, require};
use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Whether only this account can change the file or folder: it owns it, and no
/// other account may write. Group write is allowed only for the account's own
/// private group, which Debian and Ubuntu give each user (umask 002), so a
/// folder made with mkdir there is accepted.
pub fn owner_controlled(metadata: &std::fs::Metadata) -> bool {
    metadata.uid() == unsafe { libc::geteuid() }
        && metadata.mode() & 0o002 == 0
        && (metadata.mode() & 0o020 == 0 || personal_group(metadata.gid()))
}

/// A user private group: the account's primary group, with its name and no
/// listed members.
fn personal_group(gid: libc::gid_t) -> bool {
    let mut account: libc::passwd = unsafe { std::mem::zeroed() };
    let mut group: libc::group = unsafe { std::mem::zeroed() };
    let mut account_buffer = vec![0u8; 16384];
    let mut group_buffer = vec![0u8; 16384];
    let mut found_account = std::ptr::null_mut();
    let mut found_group = std::ptr::null_mut();
    if unsafe {
        libc::getpwuid_r(
            libc::geteuid(),
            &mut account,
            account_buffer.as_mut_ptr().cast(),
            account_buffer.len(),
            &mut found_account,
        )
    } != 0
        || found_account.is_null()
        || account.pw_gid != gid
        || unsafe {
            libc::getgrgid_r(
                gid,
                &mut group,
                group_buffer.as_mut_ptr().cast(),
                group_buffer.len(),
                &mut found_group,
            )
        } != 0
        || found_group.is_null()
        || account.pw_name.is_null()
        || group.gr_name.is_null()
    {
        return false;
    }
    let named = unsafe { CStr::from_ptr(group.gr_name) == CStr::from_ptr(account.pw_name) };
    named && (group.gr_mem.is_null() || unsafe { (*group.gr_mem).is_null() })
}

/// All peer paths are resolved one component at a time from pinned descriptors.
pub(crate) struct Directory(File);

impl Directory {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::from_file(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?,
        )
    }

    pub fn from_file(file: File) -> io::Result<Self> {
        require(file.metadata()?.is_dir(), "not_directory")?;
        Ok(Self(file))
    }

    pub fn require_private(&self) -> io::Result<()> {
        let metadata = self.0.metadata()?;
        // The receiver runs as a dedicated service identity, distinct from the agent.
        require(
            metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0,
            "unsafe_receive_root",
        )
    }

    /// Only this account may write here. In a Safe the agent shares the
    /// receiver's group, so group write is refused too.
    pub fn require_controlled(&self) -> io::Result<()> {
        let metadata = self.0.metadata()?;
        require(
            metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o022 == 0,
            "destination_not_controlled",
        )
    }

    /// A destination on the person's own computer, where their private group
    /// may also write.
    pub fn require_destination(&self) -> io::Result<()> {
        require(
            owner_controlled(&self.0.metadata()?),
            "destination_not_controlled",
        )
    }

    pub fn mode(&self, mode: u32) -> io::Result<()> {
        self.0
            .set_permissions(std::fs::Permissions::from_mode(mode))
    }

    pub fn metadata(&self) -> io::Result<std::fs::Metadata> {
        self.0.metadata()
    }

    /// Bytes an unprivileged writer can still use on this filesystem.
    pub fn free_space(&self) -> io::Result<u64> {
        let mut space = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: the directory descriptor and the output buffer remain live.
        if unsafe { libc::fstatvfs(self.0.as_raw_fd(), space.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let space = unsafe { space.assume_init() };
        let free = u128::from(space.f_bavail) * u128::from(space.f_frsize);
        Ok(u64::try_from(free).unwrap_or(u64::MAX))
    }

    /// Same currently mounted device, independent of durable filesystem UUID.
    pub fn same_device(&self, file: &File) -> io::Result<bool> {
        Ok(self.0.metadata()?.dev() == file.metadata()?.dev())
    }

    /// Recovery records are receiver-owned regular files, never links or data
    /// from an agent-controlled publication tree.
    pub fn record(&self, name: &str, limit: u64) -> io::Result<File> {
        let file = self.source(name)?;
        let metadata = file.metadata()?;
        require(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.nlink() == 1
                && metadata.mode() & 0o077 == 0
                && metadata.len() <= limit,
            "unsafe_file_operation_record",
        )?;
        Ok(file)
    }

    pub fn identity(&self) -> io::Result<FileIdentity> {
        FileIdentity::of(&self.0)
    }

    pub fn lock(&self) -> io::Result<()> {
        if unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn clone(&self) -> io::Result<Self> {
        Ok(Self(self.0.try_clone()?))
    }
    pub fn sync(&self) -> io::Result<()> {
        self.0.sync_all()
    }

    /// Hand one finished file to its drive. `settle` makes the tree durable.
    pub fn flush(file: &File) -> io::Result<()> {
        if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
            return Ok(());
        }
        Err(io::Error::last_os_error())
    }

    pub fn flush_entries(&self) -> io::Result<()> {
        Self::flush(&self.0)
    }

    /// Everything flushed below this directory is on permanent storage when
    /// this returns. With `unflushed`, so is everything else on the same
    /// filesystem. Linux reports a failed write only to a descriptor that was
    /// open before it, as this directory is.
    pub fn settle(&self, unflushed: bool) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if unflushed && unsafe { libc::syncfs(self.0.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(not(target_os = "linux"))]
        debug_assert!(!unflushed);
        // On macOS this also flushes the drive's own buffer.
        self.sync()
    }

    /// The type of one child, without following it.
    fn kind(&self, name: &str) -> io::Result<libc::mode_t> {
        let component = component(name)?;
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                self.0.as_raw_fd(),
                component.as_ptr(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { metadata.assume_init() }.st_mode & libc::S_IFMT)
    }

    pub fn is_link(&self, name: &str) -> io::Result<bool> {
        Ok(self.kind(name)? == libc::S_IFLNK)
    }

    pub fn source(&self, name: &str) -> io::Result<File> {
        require(
            matches!(self.kind(name)?, libc::S_IFREG | libc::S_IFDIR),
            "unsupported_source",
        )?;
        // NONBLOCK avoids hanging on a FIFO before fstat rejects special files.
        self.open_child(name, libc::O_RDONLY | libc::O_NONBLOCK)
    }

    pub fn directory(&self, name: &str) -> io::Result<Self> {
        Self::from_file(self.open_child(name, libc::O_RDONLY | libc::O_DIRECTORY)?)
    }

    pub fn create_file(&self, name: &str) -> io::Result<File> {
        self.open_child(name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
    }

    fn open_child(&self, name: &str, flags: i32) -> io::Result<File> {
        let name = component(name)?;
        // SAFETY: descriptor stays owned by self; the C string is live, NUL terminated.
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a fresh descriptor, now owned only by File.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub fn create_directory(&self, name: &str) -> io::Result<Self> {
        let name = component(name)?;
        if unsafe { libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.directory(name.to_str().map_err(|_| invalid("invalid_path"))?)
    }

    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.move_into(from, self, to)
    }

    pub fn move_into(&self, from: &str, destination: &Self, to: &str) -> io::Result<()> {
        let from = component(from)?;
        let to = component(to)?;
        if unsafe {
            libc::renameat(
                self.0.as_raw_fd(),
                from.as_ptr(),
                destination.0.as_raw_fd(),
                to.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Publish a verified entry without replacing an existing destination,
    /// including an empty directory created concurrently by the agent.
    pub fn move_exclusive(
        &self,
        from: &str,
        destination: &Self,
        to: &str,
        expected: &FileIdentity,
    ) -> io::Result<()> {
        let file = self.source(from)?;
        require(expected.matches(&file)?, "publication_changed")?;
        self.rename_exclusive(from, destination, to)
    }

    pub fn move_file_exclusive(
        &self,
        from: &str,
        destination: &Self,
        to: &str,
        expected: &File,
    ) -> io::Result<()> {
        let file = self.source(from)?.metadata()?;
        let expected = expected.metadata()?;
        require(
            file.is_file() && file.dev() == expected.dev() && file.ino() == expected.ino(),
            "publication_changed",
        )?;
        self.rename_exclusive(from, destination, to)
    }

    /// Publish a verified regular file over an existing regular file in one
    /// atomic rename. Callers must have checked that the destination entry is
    /// a regular file; a directory or symlink at `to` is never replaced.
    pub fn move_replace_file(
        &self,
        from: &str,
        destination: &Self,
        to: &str,
        expected: &FileIdentity,
    ) -> io::Result<()> {
        let file = self.source(from)?;
        require(!file.metadata()?.is_dir(), "publication_changed")?;
        require(expected.matches(&file)?, "publication_changed")?;
        drop(file);
        let from = component(from)?;
        let to = component(to)?;
        if unsafe {
            libc::renameat(
                self.0.as_raw_fd(),
                from.as_ptr(),
                destination.0.as_raw_fd(),
                to.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn rename_exclusive(
        &self,
        from: &str,
        destination: &Self,
        to: &str,
    ) -> io::Result<()> {
        let from = component(from)?;
        let to = component(to)?;
        #[cfg(target_os = "linux")]
        let result = unsafe {
            libc::renameat2(
                self.0.as_raw_fd(),
                from.as_ptr(),
                destination.0.as_raw_fd(),
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        #[cfg(target_os = "macos")]
        let result = unsafe {
            libc::renameatx_np(
                self.0.as_raw_fd(),
                from.as_ptr(),
                destination.0.as_raw_fd(),
                to.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let result = return Err(io::Error::from(io::ErrorKind::Unsupported));
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn names(&self, limit: usize) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        self.visit(|name| {
            let name = name.to_str().map_err(|_| invalid("invalid_path"))?;
            require(names.len() < limit, "entry_limit")?;
            names.push(name.to_owned());
            Ok(())
        })?;
        names.sort();
        Ok(names)
    }

    pub fn visit(&self, mut visitor: impl FnMut(&CStr) -> io::Result<()>) -> io::Result<()> {
        // A fresh open description avoids sharing the directory cursor with other walks.
        let dot = c".";
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                dot.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let directory = unsafe { libc::fdopendir(file.as_raw_fd()) };
        if directory.is_null() {
            return Err(io::Error::last_os_error());
        }
        // fdopendir owns the descriptor only on success; DirectoryStream closes it.
        let _ = file.into_raw_fd();
        let directory = DirectoryStream(directory);
        loop {
            unsafe {
                *errno() = 0;
            }
            let entry = unsafe { libc::readdir(directory.0) };
            if entry.is_null() {
                if unsafe { *errno() } != 0 {
                    return Err(io::Error::last_os_error());
                }
                break;
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if name == c"." || name == c".." {
                continue;
            }
            visitor(name)?;
        }
        Ok(())
    }

    pub fn remove_directory(&self, name: &str) -> io::Result<()> {
        let directory = self.directory(name)?;
        // This tree is receiver-created in a private root, never an arbitrary source.
        for child in directory.names(MAX_ENTRIES)? {
            if directory.source(&child)?.metadata()?.is_dir() {
                directory.remove_directory(&child)?;
                continue;
            }
            directory.unlink(&child, 0)?;
        }
        self.unlink(name, libc::AT_REMOVEDIR)
    }

    /// Remove an empty directory; a directory with any entry stays.
    pub fn remove_empty_directory(&self, name: &str) -> io::Result<()> {
        self.unlink(name, libc::AT_REMOVEDIR)
    }

    pub fn remove_file(&self, name: &str, expected: &File) -> io::Result<()> {
        let file = self.source(name)?.metadata()?;
        let expected = expected.metadata()?;
        require(
            file.is_file() && file.dev() == expected.dev() && file.ino() == expected.ino(),
            "publication_changed",
        )?;
        self.unlink(name, 0)
    }

    fn unlink(&self, name: &str, flags: i32) -> io::Result<()> {
        let name = component(name)?;
        if unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), flags) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn file_identity(file: &File) -> io::Result<FileIdentity> {
    // Linux 6.9+ FS_IOC_GETFSUUID returns the filesystem's complete external
    // UUID from this descriptor. f_fsid folds ext4's UUID to only 64 bits.
    #[repr(C)]
    struct FsUuid {
        len: u8,
        uuid: [u8; 16],
    }
    let mut uuid = FsUuid {
        len: 0,
        uuid: [0; 16],
    };
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::_IOR::<FsUuid>(0x15, 0), &mut uuid) } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "filesystem_identity_unavailable",
        ));
    }
    require((1..=16).contains(&uuid.len), "invalid_filesystem_identity")?;
    let uuid = uuid.uuid[..usize::from(uuid.len)].to_vec();
    require(
        uuid.iter().any(|byte| *byte != 0),
        "invalid_filesystem_identity",
    )?;
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FileIdentity::Linux {
        kind: unsafe { stats.assume_init() }.f_type as i64,
        uuid,
        inode: file.metadata()?.ino(),
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn file_identity(file: &File) -> io::Result<FileIdentity> {
    #[repr(C)]
    struct Attributes {
        length: u32,
        returned: libc::attribute_set_t,
        uuid: [u8; 16],
    }
    let mut request: libc::attrlist = unsafe { std::mem::zeroed() };
    request.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
    request.commonattr = libc::ATTR_CMN_RETURNED_ATTRS;
    request.volattr = libc::ATTR_VOL_INFO | libc::ATTR_VOL_UUID;
    let mut value: Attributes = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fgetattrlist(
            file.as_raw_fd(),
            (&mut request as *mut libc::attrlist).cast(),
            (&mut value as *mut Attributes).cast(),
            std::mem::size_of::<Attributes>(),
            0,
        )
    } != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "filesystem_identity_unavailable",
        ));
    }
    require(
        value.length as usize == std::mem::size_of::<Attributes>()
            && value.returned.volattr & libc::ATTR_VOL_UUID != 0
            && value.uuid.iter().any(|byte| *byte != 0),
        "invalid_filesystem_identity",
    )?;
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stats = unsafe { stats.assume_init() };
    let kind = unsafe { CStr::from_ptr(stats.f_fstypename.as_ptr()) }
        .to_str()
        .map_err(|_| invalid("invalid_filesystem_identity"))?
        .to_owned();
    Ok(FileIdentity::MacOs {
        kind,
        uuid: value.uuid,
        inode: file.metadata()?.ino(),
    })
}

struct DirectoryStream(*mut libc::DIR);

impl Drop for DirectoryStream {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}

#[cfg(target_os = "linux")]
unsafe fn errno() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
unsafe fn errno() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

fn component(name: &str) -> io::Result<CString> {
    require(
        !name.is_empty() && name != "." && name != ".." && !name.contains('/'),
        "invalid_component",
    )?;
    CString::new(name).map_err(|_| invalid("invalid_component"))
}

#[cfg(test)]
mod tests {
    use super::Directory;
    use crate::file_identity::FileIdentity;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn receiver_records_reject_aliases_public_permissions_and_oversized_metadata() {
        let root = std::env::temp_dir().join(format!(
            "oblivion-record-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let directory = Directory::open(&root).unwrap();
        let file = directory.create_file("record").unwrap();
        file.set_len(4).unwrap();
        assert!(directory.record("record", 4).is_ok());
        assert!(directory.record("record", 3).is_err());
        assert!(directory.same_device(&file).unwrap());
        let identity = FileIdentity::of(&file).unwrap();
        directory.rename("record", "renamed").unwrap();
        assert!(
            identity
                .matches(&directory.source("renamed").unwrap())
                .unwrap()
        );
        let other = directory.create_file("other").unwrap();
        assert!(!identity.matches(&other).unwrap());
        std::fs::hard_link(root.join("renamed"), root.join("alias")).unwrap();
        assert!(directory.record("renamed", 4).is_err());
        std::fs::remove_file(root.join("alias")).unwrap();
        std::fs::set_permissions(root.join("renamed"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(directory.record("renamed", 4).is_err());
        symlink(root.join("other"), root.join("link")).unwrap();
        assert!(directory.record("link", 4).is_err());
        directory.create_directory("folder").unwrap();
        assert!(directory.record("folder", 4096).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_cleanup_supports_every_valid_transfer_directory() {
        let root = std::env::temp_dir().join(format!(
            "oblivion-cleanup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let directory = Directory::open(&root).unwrap();
        let pending = directory.create_directory("pending").unwrap();
        for index in 0..4097 {
            pending.create_file(&format!("file-{index}")).unwrap();
        }
        directory.create_file("keep").unwrap();
        directory.remove_directory("pending").unwrap();
        assert!(!root.join("pending").exists());
        assert!(root.join("keep").is_file());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn exclusive_move_cannot_replace_an_existing_empty_directory() {
        let root = std::env::temp_dir().join(format!(
            "oblivion-exclusive-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let directory = Directory::open(&root).unwrap();
        directory.create_directory("source").unwrap();
        directory.create_directory("destination").unwrap();
        let expected = directory.directory("source").unwrap().identity().unwrap();
        let other = directory
            .create_directory("foreign")
            .unwrap()
            .identity()
            .unwrap();
        assert_eq!(
            directory
                .move_exclusive("source", &directory, "unreviewed", &other)
                .unwrap_err()
                .to_string(),
            "publication_changed"
        );
        assert!(!root.join("unreviewed").exists());
        assert_eq!(
            directory
                .move_exclusive("source", &directory, "destination", &expected)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert!(root.join("source").is_dir());
        assert!(root.join("destination").is_dir());
        directory
            .move_exclusive("source", &directory, "unused", &expected)
            .unwrap();
        assert!(!root.join("source").exists());
        assert!(root.join("unused").is_dir());
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod owner_tests {
    use super::{owner_controlled, personal_group};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn only_the_owner_or_its_private_group_may_write() {
        let directory = std::env::temp_dir().join(format!("oblivion-owner-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let mode = |mode| {
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap();
            std::fs::metadata(&directory).unwrap()
        };
        assert!(owner_controlled(&mode(0o700)));
        assert!(owner_controlled(&mode(0o755)));
        assert!(!owner_controlled(&mode(0o757)));
        assert!(!owner_controlled(&mode(0o777)));
        let group_write = mode(0o775);
        assert_eq!(owner_controlled(&group_write), personal_group(group_write.gid()));
        std::fs::remove_dir(&directory).unwrap();
    }
}
