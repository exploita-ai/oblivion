use serde::{Deserialize, Serialize};

pub use oblivion_wire::volume::{MAX_MIB, MIB, RESERVE_BYTES, Request, size};

pub fn growth(current: u64, mib: u64, available: u64) -> Result<u64, &'static str> {
    let target = size(mib)?;
    if target <= current {
        return Err("session_growth_only");
    }
    // The original stays intact until its enlarged encrypted copy is verified.
    if available < target + RESERVE_BYTES {
        return Err("insufficient_growth_space");
    }
    Ok(target)
}

/// An open Safe grows in place: only the new tail needs archive space. The
/// same target is allowed so a retry can finish an interrupted expansion.
pub fn online_growth(current: u64, mib: u64, available: u64) -> Result<u64, &'static str> {
    online_target(current, size(mib)?, available)
}

pub fn online_target(current: u64, target: u64, available: u64) -> Result<u64, &'static str> {
    if target < current {
        return Err("session_growth_only");
    }
    let extension = target - current;
    if available < extension.saturating_add(RESERVE_BYTES) {
        return Err("insufficient_growth_space");
    }
    Ok(target)
}

/// Automatic growth for an import that does not fit an open Safe. It covers
/// the missing bytes plus a fixed headroom for filesystem metadata and rounds
/// the total to 128 MiB steps, always adding at least one step.
pub fn automatic_growth(current: u64, needed: u64, free: Option<u64>) -> Result<u64, &'static str> {
    if !(1..=MAX_MIB * MIB).contains(&needed) {
        return Err("invalid_session_size");
    }
    let missing = match free {
        Some(free) if free <= needed => needed - free,
        Some(_) => return Err("invalid_session_size"),
        None => needed,
    };
    const STEP: u64 = 128 * MIB;
    const HEADROOM: u64 = RESERVE_BYTES;
    let minimum = current
        .checked_add(missing)
        .and_then(|value| value.checked_add(HEADROOM))
        .ok_or("invalid_session_size")?;
    let rounded = minimum
        .checked_add(STEP - 1)
        .ok_or("invalid_session_size")?
        / STEP
        * STEP;
    let target = rounded.max(
        current
            .checked_add(STEP)
            .ok_or("invalid_session_size")?,
    );
    if target > MAX_MIB * MIB {
        return Err("session_growth_limit");
    }
    Ok(target)
}

/// Free space the runtime filesystem keeps beside the archive, for the extent
/// records of the archive file itself.
pub const GENERAL_RESERVE_BYTES: u64 = 64 * MIB;

/// What the archive file grows to on a runtime disk the host enlarged: the
/// space its filesystem has free, less a reserve, whole MiB, up to `limit`,
/// the capacity the controller derived from the disk. Never smaller than
/// the archive already is.
pub fn general_target(current: u64, free: u64, limit: u64) -> u64 {
    let room = current.saturating_add(free.saturating_sub(GENERAL_RESERVE_BYTES)) / MIB * MIB;
    room.min(limit).max(current)
}

pub fn resized(target: u64, device: u64, filesystem: u64) -> bool {
    // LUKS2 reserves its header. resize2fs leaves out a last block group too
    // small for its own tables: resize.py accepts exactly that gap, which
    // stays under 13 MiB for any Safe filesystem (W-401).
    device > 0
        && device < target
        && target - device <= 32 * MIB
        && filesystem > 0
        && filesystem <= device
        && device - filesystem < 16 * MIB
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub capacity: u64,
    pub used: u64,
    pub available: u64,
}

impl Usage {
    pub fn valid(&self) -> bool {
        self.capacity <= MAX_MIB * MIB
            && self.used <= self.capacity
            && self.available <= self.capacity - self.used
    }
}

/// Every volume Oblivion formats keeps its LUKS2 headers and keyslots in the
/// first 16 MiB, before the encrypted data.
#[cfg(unix)]
pub const HEADER_BYTES: u64 = 16 * MIB;

/// Overwrite the LUKS2 headers and keyslots of a volume file that is about to
/// be freed. Its blocks can then be carved from free space but never opened
/// again, not even with the right password. Returns the bytes overwritten:
/// the whole header area, at least 16 MiB, or the whole file if smaller.
#[cfg(unix)]
pub fn erase_header(file: &std::fs::File) -> std::io::Result<u64> {
    use std::os::unix::fs::FileExt;
    let length = file.metadata()?.len();
    let end = header_end(file).unwrap_or(0).max(HEADER_BYTES).min(length);
    let zeros = vec![0u8; MIB as usize];
    let mut offset = 0;
    while offset < end {
        let count = (end - offset).min(MIB) as usize;
        file.write_all_at(&zeros[..count], offset)?;
        offset += count as u64;
    }
    file.sync_data()?;
    Ok(end)
}

/// Where the data starts in a LUKS2 file, read from its own header. A header
/// that cannot be read still gets the default 16 MiB erased.
#[cfg(unix)]
fn header_end(file: &std::fs::File) -> Option<u64> {
    use std::os::unix::fs::FileExt;
    let mut binary = [0u8; 4096];
    file.read_exact_at(&mut binary, 0).ok()?;
    if &binary[..8] != b"LUKS\xba\xbe\x00\x02" {
        return None;
    }
    let size = u64::from_be_bytes(binary[8..16].try_into().ok()?);
    if !(16 * 1024..=4 * MIB).contains(&size) {
        return None;
    }
    let mut json = vec![0u8; (size - 4096) as usize];
    file.read_exact_at(&mut json, 4096).ok()?;
    let json = &json[..json.iter().position(|byte| *byte == 0).unwrap_or(json.len())];
    let value: serde_json::Value = serde_json::from_slice(json).ok()?;
    let number = |value: &serde_json::Value| value.as_str()?.parse::<u64>().ok();
    let keyslots = number(value.get("config")?.get("keyslots_size")?)?;
    let data = value
        .get("segments")?
        .as_object()?
        .values()
        .filter_map(|segment| number(segment.get("offset")?))
        .min()
        .unwrap_or(0);
    Some(data.max(size.checked_mul(2)?.checked_add(keyslots)?))
}

#[cfg(all(test, unix))]
mod tests {
    use super::{HEADER_BYTES, MIB, erase_header};
    use std::os::unix::fs::FileExt;

    fn volume(length: u64, data_offset: u64) -> (std::path::PathBuf, std::fs::File) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "oblivion-erase-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let file = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
        file.set_len(length).unwrap();
        let size = 16 * 1024u64;
        let json = format!(
            r#"{{"keyslots":{{"0":{{"type":"luks2","area":{{"offset":"32768","size":"258048"}}}}}},"segments":{{"0":{{"type":"crypt","offset":"{data_offset}","size":"dynamic"}}}},"config":{{"json_size":"12288","keyslots_size":"16744448"}}}}"#
        );
        for at in [0, size] {
            let mut binary = vec![0u8; 4096];
            binary[..8].copy_from_slice(if at == 0 { b"LUKS\xba\xbe\x00\x02" } else { b"SKUL\xba\xbe\x00\x02" });
            binary[8..16].copy_from_slice(&size.to_be_bytes());
            file.write_all_at(&binary, at).unwrap();
            file.write_all_at(json.as_bytes(), at + 4096).unwrap();
        }
        // Wrapped key material, and the start of the encrypted data.
        file.write_all_at(b"KEYSLOT-MATERIAL", 32768).unwrap();
        file.write_all_at(b"KEYSLOT-END", data_offset - 11).unwrap();
        file.write_all_at(b"ENCRYPTED-DATA", data_offset).unwrap();
        (path, file)
    }

    fn zero_until(file: &std::fs::File, end: u64) -> bool {
        let mut buffer = vec![0u8; MIB as usize];
        let mut offset = 0;
        while offset < end {
            let count = (end - offset).min(MIB) as usize;
            file.read_exact_at(&mut buffer[..count], offset).unwrap();
            if buffer[..count].iter().any(|byte| *byte != 0) {
                return false;
            }
            offset += count as u64;
        }
        true
    }

    #[test]
    fn a_freed_volume_keeps_no_header_or_keyslot_and_its_data_area_is_untouched() {
        for (length, data_offset) in [(20 * MIB, HEADER_BYTES), (24 * MIB, 20 * MIB)] {
            let (path, file) = volume(length, data_offset);
            assert_eq!(erase_header(&file).unwrap(), data_offset);
            assert!(zero_until(&file, data_offset));
            let mut data = [0u8; 14];
            file.read_exact_at(&mut data, data_offset).unwrap();
            assert_eq!(&data, b"ENCRYPTED-DATA");
            assert_eq!(file.metadata().unwrap().len(), length);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn an_unreadable_header_still_loses_its_first_16_mib_or_the_whole_small_file() {
        let (path, file) = volume(20 * MIB, HEADER_BYTES);
        file.write_all_at(b"DAMAGED!", 0).unwrap();
        file.write_all_at(b"SECONDARY-KEYS", 4 * MIB).unwrap();
        assert_eq!(erase_header(&file).unwrap(), HEADER_BYTES);
        assert!(zero_until(&file, HEADER_BYTES));
        std::fs::remove_file(path).unwrap();

        let (path, file) = volume(20 * MIB, HEADER_BYTES);
        file.set_len(MIB).unwrap();
        assert_eq!(erase_header(&file).unwrap(), MIB);
        assert!(zero_until(&file, MIB));
        std::fs::remove_file(path).unwrap();
    }
}
