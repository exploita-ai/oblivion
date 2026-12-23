//! Each saved Safe's own RAM and processors, in its profile on the encrypted
//! archive. A Safe without this file uses the controller's default.
use crate::storage::{Error, Result, require, trusted_file};
use oblivion_host::safe_resources::{Limits, MAX_CPUS, MAX_MEMORY_MIB, Resources};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;

const NAME: &str = "resources.json";
/// What the controller keeps for itself and the gateway beside one Safe.
const CONTROLLER_RESERVE_MIB: u32 = 2048;

pub fn read(id: &str) -> Result<Option<Resources>> {
    let path = crate::storage::persistent_safe_profile(id)?.join(NAME);
    if !path
        .try_exists()
        .map_err(|_| Error("safe_resources_unavailable"))?
    {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    trusted_file(&path)?
        .take(129)
        .read_to_end(&mut bytes)
        .map_err(|_| Error("safe_resources_unavailable"))?;
    require(bytes.len() <= 128, "invalid_safe_resources")?;
    let resources: Resources =
        serde_json::from_slice(&bytes).map_err(|_| Error("invalid_safe_resources"))?;
    resources.validate().map_err(Error)?;
    Ok(Some(resources))
}

pub fn write(id: &str, resources: Resources) -> Result<()> {
    let profile = crate::storage::persistent_safe_profile(id)?;
    crate::storage::private_directory(&profile, true)?;
    let path = profile.join(NAME);
    let pending = path.with_extension("pending");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&pending)
        .map_err(|_| Error("safe_resources_save_failed"))?;
    file.write_all(&serde_json::to_vec(&resources).map_err(|_| Error("encode_failed"))?)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error("safe_resources_save_failed"))?;
    fs::rename(pending, &path).map_err(|_| Error("safe_resources_save_failed"))?;
    File::open(&profile)
        .and_then(|file| file.sync_all())
        .map_err(|_| Error("safe_resources_save_failed"))
}

/// Without its own choice the Safe follows the default again.
pub fn clear(id: &str) -> Result<()> {
    let profile = crate::storage::persistent_safe_profile(id)?;
    let path = profile.join(NAME);
    if !path
        .try_exists()
        .map_err(|_| Error("safe_resources_unavailable"))?
    {
        return Ok(());
    }
    fs::remove_file(&path).map_err(|_| Error("safe_resources_save_failed"))?;
    File::open(&profile)
        .and_then(|file| file.sync_all())
        .map_err(|_| Error("safe_resources_save_failed"))
}

/// The Safe whose VM this slot starts now, if it is a saved Safe with its own
/// choice. A RAM-only Safe, and one opened to exchange a Share, have none.
pub fn starting() -> Result<Option<Resources>> {
    let Some((id, mode)) = crate::storage::session_info()? else {
        return Ok(None);
    };
    if mode == "share" || crate::storage::ephemeral_session()? {
        return Ok(None);
    }
    read(&id)
}

/// The default of this image, and the most this controller can give one Safe.
pub fn limits(default: Resources) -> Result<Limits> {
    let memory = fs::read_to_string("/proc/meminfo").map_err(|_| Error("memory_unavailable"))?;
    let cpus = std::thread::available_parallelism()
        .map_err(|_| Error("processors_unavailable"))?
        .get();
    Ok(maximum(default, &memory, cpus))
}

fn maximum(default: Resources, meminfo: &str, cpus: usize) -> Limits {
    let total_mib = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|kib| kib.parse::<u64>().ok())
        .map_or(0, |kib| kib / 1024);
    let memory_mib = u32::try_from(total_mib.saturating_sub(u64::from(CONTROLLER_RESERVE_MIB)))
        .unwrap_or(u32::MAX)
        / 256
        * 256;
    Limits {
        default,
        maximum: Resources {
            memory_mib: memory_mib.clamp(default.memory_mib, MAX_MEMORY_MIB),
            cpus: u8::try_from(cpus).unwrap_or(u8::MAX).clamp(default.cpus, MAX_CPUS),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: Resources = Resources { memory_mib: 2048, cpus: 2 };

    #[test]
    fn one_safe_may_take_the_controller_memory_but_its_reserve_and_every_processor() {
        let limits = maximum(DEFAULT, "MemTotal:       16383656 kB\nMemFree: 1 kB\n", 16);
        assert_eq!(limits.default, DEFAULT);
        assert_eq!(limits.maximum, Resources { memory_mib: 13824, cpus: 16 });
        // A small controller still starts the default Safe it was sized for.
        let small = maximum(DEFAULT, "MemTotal: 3145728 kB\n", 1);
        assert_eq!(small.maximum, DEFAULT);
        // The largest Safe VM and its processors stay bounded on any computer.
        let large = maximum(DEFAULT, "MemTotal: 268435456 kB\n", 128);
        assert_eq!(large.maximum, Resources { memory_mib: MAX_MEMORY_MIB, cpus: MAX_CPUS });
    }
}
