//! Safe encrypted-volume commands shared by controller and native frontends.
//! Passwords and serialized requests are not diagnostic data.
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const MIB: u64 = 1024 * 1024;
pub const MAX_MIB: u64 = 1024 * 1024;
/// Free space the archive keeps after a Safe is created, imported or grown.
pub const RESERVE_BYTES: u64 = 64 * MIB;
#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    Create {
        mib: u64,
        password: Zeroizing<String>,
    },
    Grow {
        id: String,
        mib: u64,
        password: Zeroizing<String>,
    },
    /// Internal request from a file import that found its Safe full. The host
    /// derives the new size from the current volume and uses the family
    /// capability cached for the already open Safe; no password is sent.
    GrowAuto {
        id: String,
        needed: u64,
        free: Option<u64>,
    },
    Discard {
        id: String,
    },
    Usage {},
}

impl Request {
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Create { mib, password } => {
                size(*mib)?;
                if !(16..=1024).contains(&password.len()) {
                    return Err("invalid_secret_length");
                }
            }
            Self::Grow { id, mib, password } => {
                identifier(id)?;
                size(*mib)?;
                if !(1..=1024).contains(&password.len()) {
                    return Err("invalid_secret_length");
                }
            }
            Self::GrowAuto { id, needed, free } => {
                identifier(id)?;
                if !(1..=MAX_MIB * MIB).contains(needed) {
                    return Err("invalid_session_size");
                }
                if free.is_some_and(|free| free > *needed) {
                    return Err("invalid_session_size");
                }
            }
            Self::Discard { id } => identifier(id)?,
            Self::Usage {} => {}
        }
        Ok(())
    }
}

pub fn size(mib: u64) -> Result<u64, &'static str> {
    if !(128..=MAX_MIB).contains(&mib) {
        return Err("invalid_session_size");
    }
    Ok(mib * MIB)
}

fn identifier(id: &str) -> Result<(), &'static str> {
    if !crate::control::valid_id(id) {
        return Err("invalid_session_id");
    }
    Ok(())
}
