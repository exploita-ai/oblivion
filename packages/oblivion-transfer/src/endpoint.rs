//! Portable copy requests and length-delimited JSON, with Unix endpoints.
use crate::{Limits, invalid, require};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

#[cfg(unix)]
#[path = "endpoint_unix.rs"]
mod unix;
#[cfg(unix)]
pub use unix::{
    accept, documents, export, export_live_media, import, media_source, receive_open_file,
    receive_open_file_completed, receive_open_file_receipt, recover, send, send_encrypted,
    send_open_file, send_open_file_completed, send_open_file_receipt,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OfferRequest {
    pub id: String,
    pub limits: Limits,
    pub paths: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum SourceRequest {
    Browse { browse: crate::browser::Request },
    Offer(OfferRequest),
}

/// Documents offers describe the selected inputs without exposing source paths.
/// Payload framing and content manifests remain the common copy protocol.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionOffer {
    pub directories: Vec<bool>,
    pub plan: crate::selection::Plan,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub id: String,
    pub manifest_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiveRequest {
    pub approval: Approval,
    pub limits: Limits,
}

/// The peer can report why it stopped with one of these fixed frames. The exit
/// status is the one its process returns to `guest/file-channel.py`.
pub mod failure {
    const REASONS: [(u8, &[u8; 4], &str); 6] = [
        (65, b"src\n", "unsupported_source"),
        (66, b"max\n", "entry_limit"),
        (67, b"dup\n", "destination_exists"),
        (68, b"non\n", "source_not_found"),
        (69, b"nsp\n", "safe_full"),
        (70, b"bsy\n", "copy_in_progress"),
    ];

    pub(crate) fn reason(frame: &[u8; 4]) -> &'static str {
        REASONS
            .iter()
            .find(|(_, known, _)| *known == frame)
            .map_or("transfer_peer_failed", |(_, _, reason)| reason)
    }

    pub fn exit_status(error: &(dyn std::error::Error + 'static)) -> u8 {
        if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return 68;
        }
        if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
            error.kind() == std::io::ErrorKind::StorageFull || error.raw_os_error() == Some(28)
        }) {
            return 69;
        }
        let error = error.to_string();
        if error.contains("No space left on device") {
            return 69;
        }
        REASONS
            .iter()
            .find(|(_, _, reason)| *reason == error)
            .map_or(1, |(status, _, _)| *status)
    }
}

pub fn read_message<T: for<'de> Deserialize<'de>>(
    reader: &mut impl Read,
    limit: usize,
) -> io::Result<T> {
    let mut size = [0; 4];
    reader.read_exact(&mut size)?;
    // Guest relays emit eight fixed bytes when an endpoint exits with an error.
    if &size == b"fail" {
        let mut reason = [0; 4];
        reader.read_exact(&mut reason)?;
        return Err(invalid(failure::reason(&reason)));
    }
    let size = u32::from_be_bytes(size) as usize;
    require(size > 0 && size <= limit, "message_limit")?;
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(|_| invalid("invalid_message"))
}

pub fn write_message(writer: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(message).map_err(|_| invalid("invalid_message"))?;
    require(bytes.len() <= 64 * 1024, "message_limit")?;
    writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&bytes)
}
