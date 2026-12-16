//! Shared copy manifests, bounded wire messages and payload verification.
//! Filesystem and channel authority are supplied only by platform endpoints.
pub mod browser;
#[cfg(any(unix, windows))]
pub mod backup;
#[cfg(any(unix, windows))]
pub mod local_file;
#[cfg(unix)]
pub mod channel;
pub mod copy_protocol;
#[cfg(unix)]
mod directory;
#[cfg(windows)]
#[path = "windows_directory.rs"]
mod directory;
pub mod endpoint;
mod file_identity;
pub mod file_consent;
#[cfg(unix)]
mod filesystem;
pub mod media_export;
pub mod native_file_events;
pub mod native_files;
#[cfg(target_os = "linux")]
pub mod onion_file;
#[cfg(unix)]
pub mod recovery;
#[cfg(unix)]
pub mod relay;
pub mod selection;
pub mod share;
#[cfg(any(unix, windows))]
pub mod stream;
#[cfg(windows)]
mod windows_destination;
#[cfg(windows)]
pub mod windows_source;

#[cfg(unix)]
pub use directory::owner_controlled;
#[cfg(unix)]
pub use filesystem::{ExportMode, Selection, publish, receive, receive_external};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

const MAGIC: &[u8; 8] = b"OBLVCP01";
const END: &[u8; 8] = b"OBLVEND1";
const HEADER_LIMIT: usize = 8 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 16384;
pub const MAX_DOCUMENT_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const ENCRYPTED_VOLUME_NAME: &str = "session.oblivion";
pub const MAX_ENCRYPTED_VOLUME_BYTES: u64 = 1024 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub entries: usize,
    pub bytes: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Entry {
    Directory {
        path: String,
    },
    File {
        path: String,
        size: u64,
        sha256: String,
    },
}

impl Entry {
    pub fn path(&self) -> &str {
        match self {
            Self::Directory { path } | Self::File { path, .. } => path,
        }
    }
}

/// One element of the header. `Skipped` is the last one and only when a copied
/// folder contains symbolic links: they are counted for the review, not copied.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Header {
    Directory {
        path: String,
    },
    File {
        path: String,
        size: u64,
        sha256: String,
    },
    Skipped {
        links: usize,
    },
}

/// Validated once at the offer boundary, before allocating destination files.
pub struct Manifest {
    entries: Vec<Entry>,
    skipped_links: usize,
    bytes: u64,
    encoded: Vec<u8>,
}

impl Manifest {
    pub fn new(entries: Vec<Entry>, limits: Limits) -> io::Result<Self> {
        require(
            limits.entries > 0 && limits.entries <= MAX_ENTRIES,
            "invalid_entry_limit",
        )?;
        require(
            !entries.is_empty() && entries.len() <= limits.entries,
            "entry_limit",
        )?;
        let mut seen = BTreeMap::new();
        let mut bytes = 0u64;
        for entry in &entries {
            validate_path(entry.path())?;
            require(!seen.contains_key(entry.path()), "duplicate_path")?;
            if let Some((parent, _)) = entry.path().rsplit_once('/') {
                require(seen.get(parent) == Some(&true), "parent_not_declared")?;
            }
            if let Entry::File { size, sha256, .. } = entry {
                bytes = bytes
                    .checked_add(*size)
                    .ok_or_else(|| invalid("byte_limit"))?;
                require(bytes <= limits.bytes, "byte_limit")?;
                require(
                    sha256.len() == 64
                        && sha256
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "invalid_digest",
                )?;
            }
            seen.insert(entry.path(), matches!(entry, Entry::Directory { .. }));
        }
        let encoded = serde_json::to_vec(&entries).map_err(|_| invalid("invalid_manifest"))?;
        require(encoded.len() <= HEADER_LIMIT, "header_limit")?;
        Ok(Self {
            entries,
            skipped_links: 0,
            bytes,
            encoded,
        })
    }

    /// Report links left out of the selection. The digest covers what is copied.
    pub(crate) fn skipping(mut self, links: usize) -> io::Result<Self> {
        require(links <= MAX_ENTRIES, "entry_limit")?;
        self.skipped_links = links;
        Ok(self)
    }

    pub fn read(reader: &mut impl Read, limits: Limits) -> io::Result<Self> {
        let mut magic = [0; 8];
        reader.read_exact(&mut magic)?;
        require(&magic == MAGIC, "invalid_transfer_version")?;
        let mut length = [0; 4];
        reader.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        require(length > 0 && length <= HEADER_LIMIT, "header_limit")?;
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes)?;
        let mut header: Vec<Header> =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid_manifest"))?;
        let links = match header.last() {
            Some(&Header::Skipped { links }) => {
                require(links > 0, "invalid_manifest")?;
                header.pop();
                links
            }
            _ => 0,
        };
        let entries = header
            .into_iter()
            .map(|element| match element {
                Header::Directory { path } => Ok(Entry::Directory { path }),
                Header::File { path, size, sha256 } => Ok(Entry::File { path, size, sha256 }),
                Header::Skipped { .. } => Err(invalid("invalid_manifest")),
            })
            .collect::<io::Result<Vec<_>>>()?;
        Self::new(entries, limits)?.skipping(links)
    }

    pub fn write(&self, writer: &mut impl Write) -> io::Result<()> {
        let mut header = std::borrow::Cow::Borrowed(self.encoded.as_slice());
        if self.skipped_links > 0 {
            let header = header.to_mut();
            header.pop();
            write!(
                header,
                r#",{{"kind":"skipped","links":{}}}]"#,
                self.skipped_links
            )?;
        }
        require(header.len() <= HEADER_LIMIT, "header_limit")?;
        writer.write_all(MAGIC)?;
        writer.write_all(&(header.len() as u32).to_be_bytes())?;
        writer.write_all(&header)
    }

    pub fn skipped_links(&self) -> usize {
        self.skipped_links
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    pub fn sha256(&self) -> String {
        format!("{:x}", Sha256::digest(&self.encoded))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub id: String,
    pub manifest_sha256: String,
    pub entries: usize,
    pub bytes: u64,
}

/// Forward an already approved payload without opening or publishing a file.
/// Encrypted Share containers use the same hashes and terminator as the guest
/// copy endpoints; a corrupt source never produces a completed payload.
pub fn relay_payload(
    reader: &mut impl Read,
    writer: &mut impl Write,
    manifest: &Manifest,
) -> io::Result<()> {
    for entry in manifest.entries() {
        if let Entry::File { size, sha256, .. } = entry {
            require(
                copy_hash(reader, writer, *size)? == *sha256,
                "source_changed",
            )?;
        }
    }
    let mut end = [0; 8];
    reader.read_exact(&mut end)?;
    require(&end == END, "incomplete_transfer")?;
    writer.write_all(END)
}

fn validate_id(id: &str) -> io::Result<()> {
    require(
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid_transfer_id",
    )
}

fn copy_hash(reader: &mut impl Read, writer: &mut impl Write, mut size: u64) -> io::Result<String> {
    let mut buffer = [0; 64 * 1024];
    let mut hash = Sha256::new();
    while size > 0 {
        let length = size.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..length])?;
        writer.write_all(&buffer[..length])?;
        hash.update(&buffer[..length]);
        size -= length as u64;
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn validate_path(path: &str) -> io::Result<()> {
    require(!path.is_empty() && path.len() <= 4096, "invalid_path")?;
    require(!path.chars().any(|c| c.is_control() || c == '\\' || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')), "invalid_path")?;
    let components: Vec<_> = path.split('/').collect();
    require(
        components.len() <= 32
            && components
                .iter()
                .all(|part| !part.is_empty() && part.len() <= 255 && *part != "." && *part != ".."),
        "invalid_path",
    )
}

fn require(condition: bool, message: &'static str) -> io::Result<()> {
    if condition {
        return Ok(());
    }
    Err(invalid(message))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// A second copy into the same place finds the first one's lock. It fails
/// with `busy`, which the frontends explain, instead of an OS error.
#[cfg(any(unix, windows))]
fn lock_copy(directory: &directory::Directory, busy: &'static str) -> io::Result<()> {
    directory.lock().map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            invalid(busy)
        } else {
            error
        }
    })
}

#[cfg(test)]
mod tests;
