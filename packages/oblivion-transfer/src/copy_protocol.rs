//! One payload exchange for native Files transports. Platform endpoints own
//! filesystem handles; framing, approval, progress and receipts stay common.
use crate::endpoint::{Approval, ReceiveRequest, read_message, write_message};
use crate::native_file_events::Phase;
use crate::{Manifest, Receipt, require, validate_id};
use std::io::{self, Read, Write};

/// The receiver's refusal of an import larger than its free space. A
/// receiver can instead send the free space with destination_full.
pub(crate) const DESTINATION_FULL: &[u8; 8] = b"nospace\n";

/// The refusal with the free space in whole MiB: "nsp", a little-endian u32
/// and a newline. It cannot be mistaken for another reply.
#[cfg(unix)]
pub(crate) fn destination_full(free: u64) -> [u8; 8] {
    let mib = u32::try_from(free / (1024 * 1024)).unwrap_or(u32::MAX);
    let mut frame = *b"nsp0000\n";
    frame[3..7].copy_from_slice(&mib.to_le_bytes());
    frame
}

/// An import larger than the free space where it goes, refused before any
/// payload. Its text is the code the explanations already know.
#[derive(Debug)]
pub struct DestinationFull {
    /// Bytes the reviewed selection needs.
    pub needed: u64,
    /// Whole MiB free there, when the receiver said so.
    pub free_mib: Option<u32>,
}

impl std::fmt::Display for DestinationFull {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("insufficient_destination_space")
    }
}

impl std::error::Error for DestinationFull {}

impl DestinationFull {
    /// The refusal inside an error from a copy, if that is what stopped it.
    pub fn of<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a Self> {
        error.downcast_ref::<Self>().or_else(|| {
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .and_then(|inner| inner.downcast_ref::<Self>())
        })
    }

    fn refusal(accepted: &[u8; 8], needed: u64) -> Option<io::Error> {
        let free_mib = match accepted {
            DESTINATION_FULL => None,
            [b'n', b's', b'p', free @ .., b'\n'] => Some(u32::from_le_bytes(*free)),
            _ => return None,
        };
        Some(io::Error::new(
            io::ErrorKind::InvalidData,
            Self { needed, free_mib },
        ))
    }
}

pub trait Transport: Read + Write {
    fn check(&mut self) -> io::Result<()>;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn check(&mut self) -> io::Result<()> {
        (**self).check()
    }
}

pub trait Source {
    fn manifest(&self) -> &Manifest;
    fn write_payload<W: Write>(&mut self, writer: &mut W) -> io::Result<()>;
}

#[cfg(unix)]
impl Transport for crate::channel::Channel {
    fn check(&mut self) -> io::Result<()> {
        crate::channel::Channel::check(self)
    }
}

pub fn send<T: Transport, S: Source>(
    channel: &mut T,
    source: &mut S,
    id: &str,
    approved_digest: &str,
    observer: &mut dyn FnMut(Phase, u64) -> io::Result<()>,
) -> io::Result<Receipt> {
    validate_id(id)?;
    require(
        source.manifest().sha256() == approved_digest,
        "offer_not_approved",
    )?;
    observer(Phase::Copying, 0)?;
    channel.check()?;
    write_message(
        channel,
        &ReceiveRequest {
            approval: Approval {
                id: id.into(),
                manifest_sha256: approved_digest.into(),
            },
            limits: crate::Limits {
                entries: source.manifest().entries().len(),
                bytes: source.manifest().bytes(),
            },
        },
    )?;
    source.manifest().write(channel)?;
    channel.flush()?;
    let mut accepted = [0; 8];
    channel.read_exact(&mut accepted)?;
    if let Some(full) = DestinationFull::refusal(&accepted, source.manifest().bytes()) {
        return Err(full);
    }
    if let [b'f', b'a', b'i', b'l', frame @ ..] = &accepted {
        return Err(crate::invalid(crate::endpoint::failure::reason(frame)));
    }
    require(&accepted == b"receive\n", "offer_rejected")?;
    let total = source.manifest().bytes();
    source.write_payload(&mut Payload {
        inner: channel,
        observer,
        bytes: 0,
        total,
    })?;
    observer(Phase::Finalizing, total)?;
    channel.check()?;
    channel.flush()?;
    let receipt: Receipt = read_message(channel, 1024)?;
    verify_receipt(&receipt, id, source.manifest())?;
    Ok(receipt)
}

/// Offer/manifest bytes and the terminator never count as document progress.
pub(crate) struct Payload<'a, T> {
    pub inner: &'a mut T,
    pub observer: &'a mut dyn FnMut(Phase, u64) -> io::Result<()>,
    pub bytes: u64,
    pub total: u64,
}
impl<T> Payload<'_, T> {
    fn advance(&mut self, count: usize) -> io::Result<()> {
        self.bytes += (count as u64).min(self.total - self.bytes);
        (self.observer)(Phase::Copying, self.bytes)
    }
}
impl<T: Read> Read for Payload<'_, T> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        (self.observer)(Phase::Copying, self.bytes)?;
        let count = self.inner.read(buffer)?;
        self.advance(count)?;
        Ok(count)
    }
}
impl<T: Write> Write for Payload<'_, T> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        (self.observer)(Phase::Copying, self.bytes)?;
        let count = self.inner.write(buffer)?;
        self.advance(count)?;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        (self.observer)(Phase::Copying, self.bytes)?;
        self.inner.flush()
    }
}

pub(crate) fn verify_receipt(receipt: &Receipt, id: &str, manifest: &Manifest) -> io::Result<()> {
    require(
        receipt.id == id
            && receipt.manifest_sha256 == manifest.sha256()
            && receipt.entries == manifest.entries().len()
            && receipt.bytes == manifest.bytes(),
        "invalid_receipt",
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::{DESTINATION_FULL, DestinationFull, destination_full};

    #[test]
    fn the_free_space_refusal_carries_whole_mib_and_is_not_another_reply() {
        let frame = destination_full(300 * 1024 * 1024 + 5);
        let full = DestinationFull::refusal(&frame, 9).unwrap();
        let full = DestinationFull::of(&full).unwrap();
        assert_eq!((full.needed, full.free_mib), (9, Some(300)));
        let huge = DestinationFull::refusal(&destination_full(u64::MAX), 9).unwrap();
        assert_eq!(DestinationFull::of(&huge).unwrap().free_mib, Some(u32::MAX));
        let old = DestinationFull::refusal(DESTINATION_FULL, 9).unwrap();
        assert_eq!(DestinationFull::of(&old).unwrap().free_mib, None);
        for other in [b"receive\n", b"failnsp\n", b"failed!\n"] {
            assert!(DestinationFull::refusal(other, 9).is_none());
        }
    }
}
