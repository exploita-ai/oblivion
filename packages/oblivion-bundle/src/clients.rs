//! First-use clients that Oblivion may not ship, such as Claude Code. This pure
//! model reads the pinned lock and lays out the read-only image that every Safe
//! reads: a 4096-byte header, then the unchanged npm archive. Windows appends a
//! fixed-VHD footer so Hyper-V attaches the same bytes. Installers own the
//! download and the files; script/oblivion/install-agents.py is the Safe side.
use serde_json::{Value, json};

pub const LOCK: &str = include_str!("../../../script/oblivion/install-agents.json");
pub const MAGIC: &[u8] = b"OBLIVION-CLIENT-CACHE-1\n";
pub const HEADER: u64 = 4096;
pub const LIMIT: u64 = 512 * 1024 * 1024;
/// The controller finds the disk by this virtio serial and passes it to Safes
/// with the same serial.
pub const SERIAL: &str = "oblivion-clients";
/// How to fetch the client again after a failed download, on every platform
/// whose installer can be run again.
pub const RETRY: &str = "To download it now, install Oblivion again while online.";

pub struct Pinned {
    pub name: String,
    pub version: String,
    pub architecture: &'static str,
    pub package: String,
    pub url: String,
    pub integrity: String,
    pub terms: String,
}

/// The lock's name for this computer's architecture: Safes run the same one.
pub fn architecture() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "aarch64" => Some("arm64"),
        "x86_64" => Some("amd64"),
        _ => None,
    }
}

impl Pinned {
    pub fn read(lock: &str, architecture: &'static str) -> Result<Self, &'static str> {
        let lock: Value = serde_json::from_str(lock).map_err(|_| "invalid_client_lock")?;
        let metadata = &lock["agents"]["claude"];
        let source = &metadata["architectures"][architecture];
        let text = |value: &Value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or("invalid_client_lock")
        };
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
            || !pinned
                .version
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
        {
            return Err("invalid_client_lock");
        }
        Ok(pinned)
    }

    /// What the header records; install-agents.py compares the same fields.
    pub fn identity(&self) -> Value {
        json!({
            "agent": "claude",
            "architecture": self.architecture,
            "integrity": self.integrity,
            "package": self.package,
            "version": self.version,
        })
    }

    pub fn file_name(&self) -> String {
        format!("claude-{}-linux-{}.img", self.version, self.architecture)
    }

    /// The first HEADER bytes of the image for an archive of `size` bytes.
    pub fn header(&self, size: u64) -> Result<Vec<u8>, &'static str> {
        let mut identity = self.identity();
        identity["size"] = json!(size);
        let mut header = MAGIC.to_vec();
        serde_json::to_writer(&mut header, &identity).map_err(|_| "invalid_client_header")?;
        header.push(b'\n');
        if header.len() as u64 > HEADER {
            return Err("invalid_client_header");
        }
        header.resize(HEADER as usize, 0);
        Ok(header)
    }

    /// The archive size when `header` describes this pinned client, else None.
    pub fn archive_size(&self, header: &[u8]) -> Option<u64> {
        if header.len() as u64 != HEADER {
            return None;
        }
        let line = header.strip_prefix(MAGIC)?;
        let end = line.iter().position(|byte| *byte == b'\n')?;
        if line[end + 1..].iter().any(|byte| *byte != 0) {
            return None;
        }
        let mut value: Value = serde_json::from_slice(&line[..end]).ok()?;
        let size = value.as_object_mut()?.remove("size")?.as_u64()?;
        (value == self.identity() && 0 < size && size <= LIMIT).then_some(size)
    }

    /// True when a SHA-512 digest is the pinned package's.
    pub fn matches(&self, sha512: &[u8]) -> bool {
        integrity(sha512) == self.integrity
    }

    /// Printed before the download, the same on every platform.
    pub fn notice(&self) -> String {
        format!(
            "Downloading {} {} from the official npm registry (about 130 MB).\nOblivion does not include it. Each Safe installs this copy the first time you start Claude there.\nIts own terms apply: {}",
            self.name, self.version, self.terms
        )
    }
}

/// Printed when the download failed. Installation goes on without it.
pub fn failure(error: &str, retry: &str) -> String {
    format!(
        "Claude Code was not downloaded ({error}).\nEach Safe will download it through its own network the first time you start Claude there.\n{retry}"
    )
}

/// The npm integrity string of a SHA-512 digest: sha512- and standard base64.
pub fn integrity(sha512: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::from("sha512-");
    for chunk in sha512.chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let value = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
        for index in 0..4 {
            if index <= chunk.len() {
                text.push(ALPHABET[(value >> (18 - 6 * index) & 63) as usize] as char);
            } else {
                text.push('=');
            }
        }
    }
    text
}

const MIB: u64 = 1024 * 1024;
pub const VHD_FOOTER: u64 = 512;

/// Bytes of the Windows image before its footer: the header, the archive and
/// zeros up to a whole MiB, a disk size that every Hyper-V version accepts.
pub fn vhd_image(size: u64) -> u64 {
    (HEADER + size).div_ceil(MIB) * MIB
}

/// A stable disk identifier for the same archive: the first 16 bytes of its
/// SHA-512, marked as an RFC 4122 random UUID.
pub fn vhd_unique(sha512: &[u8]) -> [u8; 16] {
    let mut unique = [0; 16];
    unique.copy_from_slice(&sha512[..16]);
    unique[6] = unique[6] & 0x0f | 0x40;
    unique[8] = unique[8] & 0x3f | 0x80;
    unique
}

/// The footer that makes `size` bytes before it a fixed VHD (Microsoft's
/// Virtual Hard Disk Image Format Specification). The guest reads those bytes
/// unchanged from sector 0; the footer itself is not part of the disk.
pub fn vhd_footer(size: u64, unique: [u8; 16]) -> [u8; 512] {
    let mut footer = [0; 512];
    footer[0..8].copy_from_slice(b"conectix");
    footer[8..12].copy_from_slice(&2u32.to_be_bytes()); // Reserved feature bit.
    footer[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    footer[16..24].copy_from_slice(&u64::MAX.to_be_bytes()); // Fixed: no header.
    // Time stamp 0 keeps the same archive's image identical across installs.
    footer[28..32].copy_from_slice(b"win ");
    footer[32..36].copy_from_slice(&0x000a_0000u32.to_be_bytes());
    footer[36..40].copy_from_slice(b"Wi2k");
    footer[40..48].copy_from_slice(&size.to_be_bytes());
    footer[48..56].copy_from_slice(&size.to_be_bytes());
    let (cylinders, heads, sectors) = vhd_geometry(size);
    footer[56..58].copy_from_slice(&cylinders.to_be_bytes());
    footer[58] = heads;
    footer[59] = sectors;
    footer[60..64].copy_from_slice(&2u32.to_be_bytes()); // Fixed hard disk.
    footer[68..84].copy_from_slice(&unique);
    let sum = footer
        .iter()
        .fold(0u32, |sum, byte| sum.wrapping_add(u32::from(*byte)));
    footer[64..68].copy_from_slice(&(!sum).to_be_bytes());
    footer
}

/// CHS geometry, as the specification's appendix computes it.
fn vhd_geometry(size: u64) -> (u16, u8, u8) {
    let total = (size / 512).min(65535 * 16 * 255);
    let (sectors, heads, cylinder_heads) = if total >= 65535 * 16 * 63 {
        (255, 16, total / 255)
    } else {
        let mut sectors = 17;
        let mut cylinder_heads = total / sectors;
        let mut heads = cylinder_heads.div_ceil(1024).max(4);
        if cylinder_heads >= heads * 1024 || heads > 16 {
            sectors = 31;
            heads = 16;
            cylinder_heads = total / sectors;
        }
        if cylinder_heads >= heads * 1024 {
            sectors = 63;
            heads = 16;
            cylinder_heads = total / sectors;
        }
        (sectors, heads, cylinder_heads)
    };
    ((cylinder_heads / heads) as u16, heads as u8, sectors as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha512};

    #[test]
    fn the_built_in_lock_pins_claude_code_from_npm_for_both_architectures() {
        for architecture in ["amd64", "arm64"] {
            let pinned = Pinned::read(LOCK, architecture).unwrap();
            assert_eq!(pinned.name, "Claude Code");
            assert!(
                pinned
                    .url
                    .starts_with("https://registry.npmjs.org/@anthropic-ai/claude-code-linux-")
            );
            assert_eq!(
                pinned.file_name(),
                format!("claude-{}-linux-{architecture}.img", pinned.version)
            );
        }
        assert!(Pinned::read(LOCK, "riscv64").is_err());
        assert!(Pinned::read(&LOCK.replace("first-use", "image"), "amd64").is_err());
    }

    #[test]
    fn integrity_is_the_npm_sha512_string() {
        // echo -n abc | openssl dgst -sha512 -binary | base64
        assert_eq!(
            integrity(&Sha512::digest(b"abc")),
            "sha512-3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw=="
        );
        assert_eq!(integrity(&[0xff]), "sha512-/w==");
        assert_eq!(integrity(&[0xff, 0xfe]), "sha512-//4=");
    }

    #[test]
    fn the_header_records_the_pinned_identity_and_only_that_identity_is_read_back() {
        let pinned = Pinned::read(LOCK, "amd64").unwrap();
        let header = pinned.header(1234).unwrap();
        assert_eq!(header.len() as u64, HEADER);
        assert!(header.starts_with(MAGIC));
        assert_eq!(pinned.archive_size(&header), Some(1234));
        let other = Pinned::read(LOCK, "arm64").unwrap();
        assert_eq!(other.archive_size(&header), None);
        let mut changed = header.clone();
        changed[HEADER as usize - 1] = 1;
        assert_eq!(pinned.archive_size(&changed), None);
        assert_eq!(pinned.archive_size(&header[..100]), None);
        assert_eq!(pinned.archive_size(&pinned.header(0).unwrap()), None);
        assert_eq!(
            pinned.archive_size(&pinned.header(LIMIT + 1).unwrap()),
            None
        );
    }

    #[test]
    fn a_fixed_vhd_footer_has_the_specified_layout_and_checksum() {
        let size = vhd_image(130 * 1024 * 1024 + 7);
        assert_eq!(size, 131 * MIB);
        assert_eq!(vhd_image(MIB - HEADER), MIB);
        assert_eq!(vhd_image(MIB - HEADER + 1), 2 * MIB);
        let unique = vhd_unique(&Sha512::digest(b"archive"));
        assert_eq!(unique[6] >> 4, 4);
        assert_eq!(unique[8] >> 6, 2);
        let footer = vhd_footer(size, unique);
        assert_eq!(&footer[0..8], b"conectix");
        assert_eq!(footer[8..12], [0, 0, 0, 2]);
        assert_eq!(footer[12..16], [0, 1, 0, 0]);
        assert_eq!(footer[16..24], [0xff; 8]);
        assert_eq!(footer[24..28], [0; 4]);
        assert_eq!(&footer[28..32], b"win ");
        assert_eq!(&footer[36..40], b"Wi2k");
        assert_eq!(footer[40..48], size.to_be_bytes());
        assert_eq!(footer[48..56], size.to_be_bytes());
        assert_eq!(footer[60..64], [0, 0, 0, 2]);
        assert_eq!(footer[68..84], unique);
        assert!(footer[84..].iter().all(|byte| *byte == 0));
        let stored = u32::from_be_bytes(footer[64..68].try_into().unwrap());
        let sum = footer
            .iter()
            .enumerate()
            .filter(|(index, _)| !(64..68).contains(index))
            .fold(0u32, |sum, (_, byte)| sum + u32::from(*byte));
        assert_eq!(stored, !sum);
        // 131 MiB = 268288 sectors = 986 cylinders of 16 heads and 17 sectors,
        // rounded down as the specification does.
        assert_eq!(vhd_geometry(size), (986, 16, 17));
        assert_eq!(&footer[56..60], &[0x03, 0xda, 16, 17]);
    }

    #[test]
    fn vhd_geometry_follows_the_specification_examples() {
        assert_eq!(vhd_geometry(MIB), (30, 4, 17));
        assert_eq!(vhd_geometry(512 * MIB), (1040, 16, 63));
        assert_eq!(vhd_geometry(127 * 1024 * MIB), (65278, 16, 255));
        assert_eq!(vhd_geometry(4096 * 1024 * MIB), (65535, 16, 255));
    }
}
