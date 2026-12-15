pub use oblivion_transport::rules::{Command, Status};
use serde::{Deserialize, Serialize};

pub const LIMIT: usize = 64 * 1024;

#[derive(Deserialize, Serialize)]
pub struct Observation {
    pub label: String,
    pub host_link: String,
    pub direct_blocked: bool,
    pub age_ms: u64,
    pub tor_progress: Option<u8>,
}
