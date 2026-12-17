//! Read-only access to the virtual disk of a VHDX file, after the MS-VHDX
//! specification (v20240423):
//! https://learn.microsoft.com/openspecs/windows_protocols/ms-vhdx/83e061f8-f6e2-4de1-91bd-5d518a43d477
//! The runtime's storage is data.vhdx, so a byte of its virtual disk is found
//! through the block allocation table, not at the same offset of the file
//! (W-303). This reader never writes and cannot replay a log: whatever it
//! does not fully understand is an error, never a guess. It is
//! platform-neutral so that its tests run on every host.
use oblivion_wire::runtime_storage::{self, Stopped};
use std::io::{self, Read, Seek, SeekFrom};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

const BAT: [u8; 16] = guid(
    0x2DC2_7766,
    0xF623,
    0x4200,
    [0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08],
);
const METADATA: [u8; 16] = guid(
    0x8B7C_A206,
    0x4790,
    0x4B9A,
    [0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E],
);
const FILE_PARAMETERS: [u8; 16] = guid(
    0xCAA1_6737,
    0xFA36,
    0x4D43,
    [0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B],
);
const VIRTUAL_DISK_SIZE: [u8; 16] = guid(
    0x2FA5_4224,
    0xCD1B,
    0x4876,
    [0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8],
);
const VIRTUAL_DISK_ID: [u8; 16] = guid(
    0xBECA_12AB,
    0xB2E6,
    0x4523,
    [0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46],
);
const LOGICAL_SECTOR_SIZE: [u8; 16] = guid(
    0x8141_BF1D,
    0xA96F,
    0x4709,
    [0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F],
);
const PHYSICAL_SECTOR_SIZE: [u8; 16] = guid(
    0xCDA3_48C7,
    0x445D,
    0x4471,
    [0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56],
);

/// What the runtime's storage in `file`, its data.vhdx, holds: the answer
/// its controller would give, as runtime_storage::probe reads it. None: the
/// file is not a VHDX this reader fully understands, a read failed, or the
/// probe could not decide.
pub fn stopped_storage<F: Read + Seek>(file: F) -> Option<Stopped> {
    let mut disk = VirtualDisk::open(file)?;
    runtime_storage::probe(|offset, buffer| disk.read(offset, buffer))
}

/// What was read of one stopped generation's storage, so that it is read
/// once, not at every status the manager asks for every five seconds while
/// the runtime is stopped (W-502). The storage of a stopped generation does
/// not change: only a new generation's VM writes to it. `generation` names
/// the journal's generation and phase; an answer that could not be read is
/// not kept, so it is read again.
pub struct StoppedReads(Option<(String, Stopped)>);

impl StoppedReads {
    pub const fn new() -> Self {
        Self(None)
    }

    /// The answer for `generation`: the one read before, or what `read`
    /// finds now.
    pub fn answer(
        &mut self,
        generation: &str,
        read: impl FnOnce() -> Option<Stopped>,
    ) -> Option<Stopped> {
        if let Some((read_for, stopped)) = &self.0 {
            if read_for == generation {
                return Some(*stopped);
            }
        }
        let stopped = read();
        self.0 = stopped.map(|stopped| (generation.to_owned(), stopped));
        stopped
    }
}

impl Default for StoppedReads {
    fn default() -> Self {
        Self::new()
    }
}

/// The virtual disk of a dynamic or fixed VHDX, read through its block
/// allocation table.
pub struct VirtualDisk<F> {
    file: F,
    length: u64,
    block: u64,
    chunk_ratio: u64,
    size: u64,
    bat: Region,
    /// The regions and the log, which no payload block may overlap.
    objects: Vec<Region>,
}

impl<F: Read + Seek> VirtualDisk<F> {
    /// Checks the headers, the region table, the metadata and the size of the
    /// block allocation table. None: anything else than a VHDX this reader
    /// fully understands.
    pub fn open(mut file: F) -> Option<Self> {
        let length = file.seek(SeekFrom::End(0)).ok()?;
        if length < MIB || read(&mut file, 0, 8)? != *b"vhdxfile" {
            return None;
        }
        let first = read(&mut file, 64 * KIB, 4096)?;
        let header = current_header(first, read(&mut file, 128 * KIB, 4096)?)?;
        // A non-zero LogGuid means the log may hold BAT or metadata updates
        // that must be replayed before anything else in the file is read.
        if header[48..64] != [0; 16] || u16::from_le_bytes(field(&header, 66)) != 1 {
            return None;
        }
        let mut objects = regions(&mut file, length)?;
        let log = Region {
            id: None,
            offset: u64::from_le_bytes(field(&header, 72)),
            length: u64::from(u32::from_le_bytes(field(&header, 68))),
        };
        if log.length > 0 {
            objects.push(log);
        }
        let bat = *objects.iter().find(|region| region.id == Some(BAT))?;
        let metadata = *objects.iter().find(|region| region.id == Some(METADATA))?;
        let disk = parameters(&mut file, metadata)?;
        // Payload and sector bitmap entries interleave by chunk; for a
        // dynamic disk the last entry locates the last payload block.
        let chunk_ratio = (1 << 23) * disk.logical_sector / disk.block;
        let blocks = disk.size.div_ceil(disk.block);
        let entries = blocks + (blocks - 1) / chunk_ratio;
        if bat.length < entries.checked_mul(8)? {
            return None;
        }
        Some(Self {
            file,
            length,
            block: disk.block,
            chunk_ratio,
            size: disk.size,
            bat,
            objects,
        })
    }

    /// Fills `buffer` from byte `offset` of the virtual disk. Blocks that were
    /// never written, or are defined as zeros, read as zeros.
    pub fn read(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(buffer.len() as u64);
        if end.is_none_or(|end| end > self.size) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut done = 0;
        while done < buffer.len() {
            let position = offset + done as u64;
            let within = position % self.block;
            let count = (self.block - within).min((buffer.len() - done) as u64) as usize;
            let piece = &mut buffer[done..done + count];
            match self.payload(position / self.block)? {
                Some(start) => {
                    self.file.seek(SeekFrom::Start(start + within))?;
                    self.file.read_exact(piece)?;
                }
                None => piece.fill(0),
            }
            done += count;
        }
        Ok(())
    }

    /// The file offset of payload block `index`. None: the block is not
    /// present or is defined as zeros.
    fn payload(&mut self, index: u64) -> io::Result<Option<u64>> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        // Each chunk of chunk_ratio payload entries is followed by the entry
        // of its sector bitmap block (MS-VHDX 2.5).
        let at = (index + index / self.chunk_ratio) * 8;
        if at + 8 > self.bat.length {
            return Err(invalid());
        }
        let mut entry = [0; 8];
        self.file.seek(SeekFrom::Start(self.bat.offset + at))?;
        self.file.read_exact(&mut entry)?;
        let entry = u64::from_le_bytes(entry);
        if (entry >> 3) & 0x1_FFFF != 0 {
            return Err(invalid());
        }
        match entry & 0b111 {
            // PAYLOAD_BLOCK_NOT_PRESENT and PAYLOAD_BLOCK_ZERO.
            0 | 2 => Ok(None),
            // PAYLOAD_BLOCK_FULLY_PRESENT.
            6 => {
                let block = Region {
                    id: None,
                    offset: (entry >> 20).checked_mul(MIB).ok_or_else(invalid)?,
                    length: self.block,
                };
                if block.offset < MIB
                    || block.end().is_none_or(|end| end > self.length)
                    || self.objects.iter().any(|object| object.overlaps(&block))
                {
                    return Err(invalid());
                }
                Ok(Some(block.offset))
            }
            // Undefined or unmapped contents, a differencing-only state, or a
            // reserved value.
            _ => Err(invalid()),
        }
    }
}

#[derive(Clone, Copy)]
struct Region {
    id: Option<[u8; 16]>,
    offset: u64,
    length: u64,
}

impl Region {
    fn end(&self) -> Option<u64> {
        self.offset.checked_add(self.length)
    }

    fn overlaps(&self, other: &Region) -> bool {
        self.end()
            .zip(other.end())
            .is_none_or(|(end, other_end)| self.offset < other_end && other.offset < end)
    }
}

/// The header that is valid and has the greater sequence number. Two valid
/// headers with the same number leave no current header: the file is corrupt.
fn current_header(first: Vec<u8>, second: Vec<u8>) -> Option<Vec<u8>> {
    let valid = |header: &[u8]| header[0..4] == *b"head" && checksum(header);
    let sequence = |header: &[u8]| u64::from_le_bytes(field(header, 8));
    match (valid(&first), valid(&second)) {
        (true, false) => Some(first),
        (false, true) => Some(second),
        (true, true) if sequence(&first) > sequence(&second) => Some(first),
        (true, true) if sequence(&second) > sequence(&first) => Some(second),
        _ => None,
    }
}

/// Every region of the region table at 192 KiB, or of its copy at 256 KiB
/// when the first is not valid. Both known regions must be present; an
/// unknown region marked required means the file cannot be read.
fn regions<F: Read + Seek>(file: &mut F, length: u64) -> Option<Vec<Region>> {
    let table = [192 * KIB, 256 * KIB].into_iter().find_map(|offset| {
        let table = read(file, offset, 64 * KIB as usize)?;
        (table[0..4] == *b"regi"
            && checksum(&table)
            && u32::from_le_bytes(field(&table, 8)) <= 2047)
            .then_some(table)
    })?;
    let count = u32::from_le_bytes(field(&table, 8)) as usize;
    let mut regions = Vec::new();
    for entry in table[16..].chunks_exact(32).take(count) {
        let region = Region {
            id: Some(field(entry, 0)),
            offset: u64::from_le_bytes(field(entry, 16)),
            length: u64::from(u32::from_le_bytes(field(entry, 24))),
        };
        let known = matches!(region.id, Some(BAT | METADATA));
        match u32::from_le_bytes(field(entry, 28)) {
            0 => {}
            1 if known => {}
            _ => return None,
        }
        if region.offset < MIB
            || region.offset % MIB != 0
            || region.length % MIB != 0
            || known && (region.length == 0 || region.end()? > length)
            || regions.iter().any(|other: &Region| other.id == region.id)
        {
            return None;
        }
        regions.push(region);
    }
    Some(regions)
}

struct Disk {
    block: u64,
    logical_sector: u64,
    size: u64,
}

/// The block size, sector size and disk size from the metadata region. A
/// differencing disk, or a required item this reader does not know, is
/// refused.
fn parameters<F: Read + Seek>(file: &mut F, metadata: Region) -> Option<Disk> {
    let table = read(file, metadata.offset, 64 * KIB as usize)?;
    let count = usize::from(u16::from_le_bytes(field(&table, 10)));
    if table[0..8] != *b"metadata" || count > 2047 {
        return None;
    }
    let mut seen = Vec::new();
    let (mut parameters, mut size, mut logical, mut physical) = (None, None, None, None);
    for entry in table[32..].chunks_exact(32).take(count) {
        let id: [u8; 16] = field(entry, 0);
        let offset = u64::from(u32::from_le_bytes(field(entry, 16)));
        let length = u32::from_le_bytes(field(entry, 20));
        let flags = u32::from_le_bytes(field(entry, 24));
        let user = flags & 1 != 0;
        let required = flags & 0b100 != 0;
        if flags >> 3 != 0 || seen.contains(&(id, user)) {
            return None;
        }
        seen.push((id, user));
        let slot = match id {
            _ if user && !required => continue,
            FILE_PARAMETERS if !user => &mut parameters,
            VIRTUAL_DISK_SIZE if !user => &mut size,
            LOGICAL_SECTOR_SIZE if !user => &mut logical,
            PHYSICAL_SECTOR_SIZE if !user => &mut physical,
            VIRTUAL_DISK_ID if !user => continue,
            _ if !required => continue,
            // Includes the parent locator of a differencing disk.
            _ => return None,
        };
        let expected = if matches!(id, FILE_PARAMETERS | VIRTUAL_DISK_SIZE) {
            8
        } else {
            4
        };
        if length != expected || offset < 64 * KIB || offset + u64::from(length) > metadata.length {
            return None;
        }
        *slot = Some(read(file, metadata.offset + offset, expected as usize)?);
    }
    let parameters = parameters?;
    let block = u64::from(u32::from_le_bytes(field(&parameters, 0)));
    // Bit 0 is LeaveBlockAllocated, bit 1 HasParent; the rest is reserved.
    let flags = u32::from_le_bytes(field(&parameters, 4));
    let size = u64::from_le_bytes(field(&size?, 0));
    let logical = u64::from(u32::from_le_bytes(field(&logical?, 0)));
    let physical = physical.map(|value| u32::from_le_bytes(field(&value, 0)));
    if !block.is_power_of_two()
        || !(MIB..=256 * MIB).contains(&block)
        || flags & !1 != 0
        || !matches!(logical, 512 | 4096)
        || physical.is_some_and(|physical| !matches!(physical, 512 | 4096))
        || size < 2 * KIB
        || size % logical != 0
        || size > 64 * 1024 * 1024 * MIB
    {
        return None;
    }
    Some(Disk {
        block,
        logical_sector: logical,
        size,
    })
}

/// A CRC-32C over the structure, with its Checksum field at bytes 4..8 read
/// as zero, equals that field.
fn checksum(structure: &[u8]) -> bool {
    let mut copy = structure.to_vec();
    copy[4..8].fill(0);
    crc32c(&copy) == u32::from_le_bytes(field(structure, 4))
}

/// CRC-32C (Castagnoli), as MS-VHDX section 1.4 specifies.
fn crc32c(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0x82F6_3B78 & 0u32.wrapping_sub(crc & 1))
        })
    })
}

fn read<F: Read + Seek>(file: &mut F, offset: u64, length: usize) -> Option<Vec<u8>> {
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = vec![0; length];
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

fn field<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    std::array::from_fn(|index| bytes[at + index])
}

/// A GUID in its binary form: the first three fields little-endian.
const fn guid(first: u32, second: u16, third: u16, rest: [u8; 8]) -> [u8; 16] {
    let [a, b, c, d] = first.to_le_bytes();
    let [e, f] = second.to_le_bytes();
    let [g, h] = third.to_le_bytes();
    [
        a, b, c, d, e, f, g, h, rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6],
        rest[7],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const HEADER: u64 = 64 * KIB;
    const METADATA_AT: u64 = MIB;
    const BAT_AT: u64 = 2 * MIB;
    const BLOCK_AT: u64 = 3 * MIB;
    const GIB: u64 = 1024 * MIB;
    const LABEL: &[u8; 16] = b"OBLIVION-RUNTIME";

    #[derive(Clone)]
    struct Image {
        bytes: Vec<u8>,
        block: u64,
        chunk_ratio: u64,
        size: u64,
    }

    impl Image {
        /// A dynamic 4 GiB VHDX as Windows creates the runtime's data.vhdx: 1
        /// MiB blocks, 512-byte logical and 4096-byte physical sectors. Block
        /// 0, at 3 MiB in the file, holds an ext4 superblock's magic and label.
        fn new() -> Self {
            let mut image = Self::with(MIB, 512, 4 * GIB);
            image.place(1080, &[0x53, 0xEF]);
            image.place(1144, LABEL);
            assert_eq!(image.bytes.len() as u64, BLOCK_AT + MIB);
            image
        }

        /// A dynamic VHDX whose blocks are all not present.
        fn with(block: u64, logical: u32, size: u64) -> Self {
            let mut image = Self {
                bytes: vec![0; BLOCK_AT as usize],
                block,
                chunk_ratio: (1 << 23) * u64::from(logical) / block,
                size,
            };
            image.bytes[0..8].copy_from_slice(b"vhdxfile");
            image.header(HEADER, 1, [0; 16]);
            image.header(2 * HEADER, 0, [0; 16]);
            for table in [192 * KIB, 256 * KIB] {
                image.regions(
                    table,
                    &[(BAT, BAT_AT, MIB, 1), (METADATA, METADATA_AT, MIB, 1)],
                );
            }
            image.metadata(&[
                (
                    FILE_PARAMETERS,
                    0,
                    &[(block as u32).to_le_bytes(), [0; 4]].concat(),
                ),
                (VIRTUAL_DISK_SIZE, 0, &size.to_le_bytes()),
                (VIRTUAL_DISK_ID, 0, &[7; 16]),
                (LOGICAL_SECTOR_SIZE, 0, &logical.to_le_bytes()),
                (PHYSICAL_SECTOR_SIZE, 0, &4096u32.to_le_bytes()),
            ]);
            image
        }

        /// Writes `bytes` at byte `at` of the virtual disk, appending a
        /// payload block to the file for each block not yet present.
        fn place(&mut self, at: u64, bytes: &[u8]) {
            let mut done = 0;
            while done < bytes.len() {
                let position = at + done as u64;
                let index = position / self.block;
                let within = position % self.block;
                let count = ((self.block - within) as usize).min(bytes.len() - done);
                let slot = index + index / self.chunk_ratio;
                let mut entry = self.bat(slot);
                if entry & 0b111 != 6 {
                    let offset = (self.bytes.len() as u64).next_multiple_of(MIB);
                    self.bytes.resize((offset + self.block) as usize, 0);
                    entry = 6 | (offset / MIB) << 20;
                    self.set_bat(slot, entry);
                }
                self.write((entry >> 20) * MIB + within, &bytes[done..done + count]);
                done += count;
            }
        }

        fn bat(&self, slot: u64) -> u64 {
            u64::from_le_bytes(field(&self.bytes, (BAT_AT + 8 * slot) as usize))
        }

        fn set_bat(&mut self, slot: u64, value: u64) {
            self.write(BAT_AT + 8 * slot, &value.to_le_bytes());
        }

        fn write(&mut self, at: u64, bytes: &[u8]) {
            self.bytes[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
        }

        fn seal(&mut self, at: u64, length: u64) {
            self.write(at + 4, &[0; 4]);
            let sum = crc32c(&self.bytes[at as usize..(at + length) as usize]);
            self.write(at + 4, &sum.to_le_bytes());
        }

        fn header(&mut self, at: u64, sequence: u64, log: [u8; 16]) {
            self.write(at, &[0; 4096]);
            self.write(at, b"head");
            self.write(at + 8, &sequence.to_le_bytes());
            self.write(at + 48, &log);
            self.write(at + 66, &1u16.to_le_bytes());
            self.seal(at, 4096);
        }

        fn regions(&mut self, at: u64, entries: &[([u8; 16], u64, u64, u32)]) {
            self.write(at, &vec![0; 64 * KIB as usize]);
            self.write(at, b"regi");
            self.write(at + 8, &(entries.len() as u32).to_le_bytes());
            for (index, (id, offset, length, required)) in entries.iter().enumerate() {
                let entry = at + 16 + 32 * index as u64;
                self.write(entry, id);
                self.write(entry + 16, &offset.to_le_bytes());
                self.write(entry + 24, &(*length as u32).to_le_bytes());
                self.write(entry + 28, &required.to_le_bytes());
            }
            self.seal(at, 64 * KIB);
        }

        fn metadata(&mut self, items: &[([u8; 16], u32, &[u8])]) {
            self.write(METADATA_AT, &vec![0; MIB as usize]);
            self.write(METADATA_AT, b"metadata");
            self.write(METADATA_AT + 10, &(items.len() as u16).to_le_bytes());
            let mut offset = 64 * KIB;
            for (index, (id, flags, value)) in items.iter().enumerate() {
                let entry = METADATA_AT + 32 + 32 * index as u64;
                self.write(entry, id);
                self.write(entry + 16, &(offset as u32).to_le_bytes());
                self.write(entry + 20, &(value.len() as u32).to_le_bytes());
                // Known system items are required ones.
                self.write(entry + 24, &(flags | 0b100).to_le_bytes());
                self.write(METADATA_AT + offset, value);
                offset += 4096;
            }
        }

        fn entry(&mut self, value: u64) {
            self.set_bat(0, value);
        }

        fn read(&self, at: u64, length: usize) -> Option<Vec<u8>> {
            let mut disk = VirtualDisk::open(Cursor::new(&self.bytes))?;
            let mut buffer = vec![0; length];
            disk.read(at, &mut buffer).ok()?;
            Some(buffer)
        }

        /// Whether the virtual disk holds the ext4 magic and the runtime's
        /// label where the superblock keeps them.
        fn formatted(&self) -> Option<bool> {
            let superblock = self.read(1080, 80)?;
            Some(superblock[..2] == [0x53, 0xEF] && superblock[64..] == *LABEL)
        }

        fn stopped(&self) -> Option<Stopped> {
            stopped_storage(Cursor::new(&self.bytes))
        }
    }

    /// W-502: the manager's status every five seconds reads a stopped
    /// generation's storage once; another generation, or an answer that
    /// could not be read, is read again.
    #[test]
    fn a_stopped_generation_is_read_once() {
        let mut reads = StoppedReads::new();
        let mut count = 0;
        let mut answer = |reads: &mut StoppedReads, generation: &str, value| {
            reads.answer(generation, || {
                count += 1;
                value
            })
        };
        assert_eq!(answer(&mut reads, "a.recovery", None), None);
        assert_eq!(
            answer(&mut reads, "a.recovery", Some(Stopped::NeedsRepair)),
            Some(Stopped::NeedsRepair)
        );
        for _ in 0..3 {
            assert_eq!(
                answer(&mut reads, "a.recovery", Some(Stopped::Locked)),
                Some(Stopped::NeedsRepair)
            );
        }
        assert_eq!(
            answer(&mut reads, "a.stopped", Some(Stopped::NeedsRepair)),
            Some(Stopped::NeedsRepair)
        );
        assert_eq!(
            answer(&mut reads, "b.stopped", Some(Stopped::Locked)),
            Some(Stopped::Locked)
        );
        assert_eq!(answer(&mut reads, "c.stopped", None), None);
        assert_eq!(
            answer(&mut reads, "b.stopped", Some(Stopped::NoArchive)),
            Some(Stopped::NoArchive)
        );
        assert_eq!(count, 6);
    }

    #[test]
    fn crc32c_matches_the_castagnoli_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn a_formatted_first_block_is_found_through_the_bat() {
        assert_eq!(Image::new().formatted(), Some(true));
        // The same bytes at byte 1080 of the file itself decide nothing.
        let mut image = Image::new();
        image.write(BLOCK_AT + 1144, b"OTHER-FILESYSTEM");
        image.write(1080, &[0x53, 0xEF]);
        image.write(1144, LABEL);
        assert_eq!(image.formatted(), Some(false));
    }

    #[test]
    fn a_first_block_holding_only_the_initialization_marker_is_not_formatted() {
        let mut image = Image::new();
        image.write(BLOCK_AT, &vec![0; MIB as usize]);
        image.write(
            BLOCK_AT,
            b"OBLIVION-RUNTIME-1\n0123456789abcdef0123456789abcdef\n",
        );
        assert_eq!(image.formatted(), Some(false));
    }

    #[test]
    fn an_absent_or_zero_first_block_is_not_formatted() {
        let mut image = Image::new();
        image.entry(0);
        assert_eq!(image.formatted(), Some(false));
        // A stale file offset in a not-present entry is reserved and ignored.
        image.entry((BLOCK_AT / MIB) << 20);
        assert_eq!(image.formatted(), Some(false));
        image.entry(2);
        assert_eq!(image.formatted(), Some(false));
    }

    #[test]
    fn undefined_unmapped_or_reserved_block_states_are_unknown() {
        for state in [1, 3, 4, 5, 7] {
            let mut image = Image::new();
            image.entry(state | (BLOCK_AT / MIB) << 20);
            assert_eq!(image.formatted(), None, "state {state}");
        }
        let mut image = Image::new();
        image.entry(6 | 1 << 3 | (BLOCK_AT / MIB) << 20);
        assert_eq!(image.formatted(), None);
    }

    #[test]
    fn bad_signatures_or_checksums_are_unknown() {
        let mut image = Image::new();
        image.write(0, b"vhdxfilx");
        assert_eq!(image.formatted(), None);

        let mut image = Image::new();
        image.write(HEADER, b"hea_");
        image.write(2 * HEADER, b"hea_");
        assert_eq!(image.formatted(), None);

        let mut image = Image::new();
        image.write(192 * KIB, b"reg_");
        image.write(256 * KIB, b"reg_");
        assert_eq!(image.formatted(), None);

        let mut image = Image::new();
        image.write(192 * KIB + 100, &[1]);
        image.write(256 * KIB + 100, &[1]);
        assert_eq!(image.formatted(), None);

        let mut image = Image::new();
        image.write(METADATA_AT, b"metadatx");
        assert_eq!(image.formatted(), None);
    }

    #[test]
    fn the_backup_region_table_replaces_an_invalid_first_one() {
        let mut image = Image::new();
        image.write(192 * KIB, b"reg_");
        assert_eq!(image.formatted(), Some(true));
        let mut image = Image::new();
        image.write(192 * KIB + 100, &[1]);
        assert_eq!(image.formatted(), Some(true));
    }

    #[test]
    fn only_the_valid_header_with_the_greater_sequence_number_is_read() {
        // The current header says a log must be replayed: unknown.
        let mut image = Image::new();
        image.header(2 * HEADER, 2, [9; 16]);
        assert_eq!(image.formatted(), None);
        // An older header with a log does not count.
        let mut image = Image::new();
        image.header(2 * HEADER, 0, [9; 16]);
        assert_eq!(image.formatted(), Some(true));
        // Nor does an invalid one with a greater number.
        image.header(2 * HEADER, 5, [9; 16]);
        image.write(2 * HEADER + 200, &[1]);
        assert_eq!(image.formatted(), Some(true));
        // Two valid headers with the same number leave none current.
        let mut image = Image::new();
        image.header(2 * HEADER, 1, [0; 16]);
        assert_eq!(image.formatted(), None);
    }

    #[test]
    fn block_sizes_out_of_range_are_unknown() {
        for block in [512 * KIB, 3 * MIB, 512 * MIB, 0] {
            let mut image = Image::new();
            let parameters = [(block as u32).to_le_bytes(), [0; 4]].concat();
            image.write(METADATA_AT + 64 * KIB, &parameters);
            assert_eq!(image.formatted(), None, "block {block}");
        }
        // A valid 32 MiB block that would run past the end of the file.
        let mut image = Image::new();
        let parameters = [(32 * MIB as u32).to_le_bytes(), [0; 4]].concat();
        image.write(METADATA_AT + 64 * KIB, &parameters);
        assert_eq!(image.formatted(), None);
    }

    #[test]
    fn block_offsets_out_of_range_are_unknown() {
        // Inside the header section, on the metadata region, on the BAT and
        // past the end of the file.
        for offset_mb in [0, 1, 2, 4, 1 << 43] {
            let mut image = Image::new();
            image.entry(6 | offset_mb << 20);
            assert_eq!(image.formatted(), None, "offset {offset_mb} MiB");
        }
        // On the log.
        let mut image = Image::new();
        image.write(HEADER + 68, &(MIB as u32).to_le_bytes());
        image.write(HEADER + 72, &BLOCK_AT.to_le_bytes());
        image.seal(HEADER, 4096);
        assert_eq!(image.formatted(), None);
    }

    #[test]
    fn regions_must_be_aligned_known_and_inside_the_file() {
        let unknown = guid(1, 2, 3, [4; 8]);
        for entries in [
            vec![
                (BAT, BAT_AT, MIB, 1),
                (METADATA, METADATA_AT, MIB, 1),
                (unknown, 5 * MIB, MIB, 1),
            ],
            vec![
                (BAT, BAT_AT + 4096, MIB, 1),
                (METADATA, METADATA_AT, MIB, 1),
            ],
            vec![(BAT, BAT_AT, MIB, 1), (METADATA, METADATA_AT, 64 * MIB, 1)],
            vec![(BAT, BAT_AT, 0, 1), (METADATA, METADATA_AT, MIB, 1)],
            vec![(METADATA, METADATA_AT, MIB, 1)],
            vec![
                (BAT, BAT_AT, MIB, 1),
                (BAT, BAT_AT, MIB, 1),
                (METADATA, METADATA_AT, MIB, 1),
            ],
            vec![(BAT, BAT_AT, MIB, 2), (METADATA, METADATA_AT, MIB, 1)],
        ] {
            let mut image = Image::new();
            for table in [192 * KIB, 256 * KIB] {
                image.regions(table, &entries);
            }
            assert_eq!(image.formatted(), None);
        }
        // An unknown optional region is kept but not needed.
        let mut image = Image::new();
        for table in [192 * KIB, 256 * KIB] {
            image.regions(
                table,
                &[
                    (BAT, BAT_AT, MIB, 1),
                    (METADATA, METADATA_AT, MIB, 1),
                    (unknown, 5 * MIB, MIB, 0),
                ],
            );
        }
        assert_eq!(image.formatted(), Some(true));
    }

    #[test]
    fn differencing_disks_and_unknown_required_metadata_are_unknown() {
        let parent = guid(
            0xA8D3_5F2D,
            0xB30B,
            0x454D,
            [0xAB, 0xF7, 0xD3, 0xD8, 0x48, 0x34, 0xAB, 0x0C],
        );
        let size = (4 * 1024 * MIB).to_le_bytes();
        let sector = 512u32.to_le_bytes();
        for (parameters, extra) in [
            (
                [(MIB as u32).to_le_bytes(), 2u32.to_le_bytes()].concat(),
                None,
            ),
            (
                [(MIB as u32).to_le_bytes(), 4u32.to_le_bytes()].concat(),
                None,
            ),
            ([(MIB as u32).to_le_bytes(), [0; 4]].concat(), Some(parent)),
        ] {
            let mut image = Image::new();
            let mut items: Vec<([u8; 16], u32, &[u8])> = vec![
                (FILE_PARAMETERS, 0, &parameters),
                (VIRTUAL_DISK_SIZE, 0, &size),
                (LOGICAL_SECTOR_SIZE, 0, &sector),
            ];
            if let Some(id) = extra {
                items.push((id, 0, &[0; 20]));
            }
            image.metadata(&items);
            assert_eq!(image.formatted(), None);
        }
        // A fully provisioned disk may leave its blocks allocated.
        let mut image = Image::new();
        let parameters = [(MIB as u32).to_le_bytes(), 1u32.to_le_bytes()].concat();
        image.metadata(&[
            (FILE_PARAMETERS, 0, &parameters),
            (VIRTUAL_DISK_SIZE, 0, &size),
            (LOGICAL_SECTOR_SIZE, 0, &sector),
        ]);
        assert_eq!(image.formatted(), Some(true));
    }

    #[test]
    fn disk_sizes_and_sector_sizes_out_of_range_are_unknown() {
        let parameters = [(MIB as u32).to_le_bytes(), [0; 4]].concat();
        for (size, sector) in [
            (0, 512),
            (4 * 1024 * MIB + 1, 512),
            (65 * 1024 * 1024 * MIB, 512),
            (4 * 1024 * MIB, 1024),
        ] {
            let mut image = Image::new();
            image.metadata(&[
                (FILE_PARAMETERS, 0, &parameters),
                (VIRTUAL_DISK_SIZE, 0, &u64::to_le_bytes(size)),
                (LOGICAL_SECTOR_SIZE, 0, &u32::to_le_bytes(sector)),
            ]);
            assert_eq!(image.formatted(), None, "size {size} sector {sector}");
        }
        // A BAT region too small for every block of the disk.
        let mut image = Image::new();
        image.metadata(&[
            (FILE_PARAMETERS, 0, &parameters),
            (VIRTUAL_DISK_SIZE, 0, &(1024 * 1024 * MIB).to_le_bytes()),
            (LOGICAL_SECTOR_SIZE, 0, &512u32.to_le_bytes()),
        ]);
        assert_eq!(image.formatted(), None);
    }

    #[test]
    fn short_or_unreadable_files_are_unknown() {
        assert!(VirtualDisk::open(Cursor::new(Vec::new())).is_none());
        let image = Image::new();
        assert!(VirtualDisk::open(Cursor::new(&image.bytes[..2 * MIB as usize])).is_none());
        assert_eq!(stopped_storage(Cursor::new(Vec::new())), None);
    }

    #[test]
    fn payload_blocks_skip_the_sector_bitmap_entry_of_each_chunk() {
        for (block, logical, chunk_ratio) in
            [(MIB, 512, 4096), (MIB, 4096, 32768), (2 * MIB, 512, 2048)]
        {
            let size = (chunk_ratio + 2) * block;
            let mut image = Image::with(block, logical, size);
            assert_eq!(image.chunk_ratio, chunk_ratio);
            // Where a reader that ignored the interleaving would look for
            // payload block chunk_ratio: the sector bitmap entry of chunk 0.
            let decoy = image.bytes.len() as u64;
            image.bytes.resize((decoy + block) as usize, 0xBB);
            image.set_bat(chunk_ratio, 6 | (decoy / MIB) << 20);
            let boundary = chunk_ratio * block;
            image.place(boundary - 4, &[0xCC; 4]);
            image.place(boundary, &[0xAA; 4]);
            assert_eq!(image.bat(chunk_ratio + 1) & 0b111, 6);
            let expected = [[0xCC; 4], [0xAA; 4]].concat();
            assert_eq!(image.read(boundary - 4, 8), Some(expected));
            // Blocks never written read as zeros, up to the end of the disk.
            assert_eq!(image.read(boundary + block, 8), Some(vec![0; 8]));
            assert_eq!(image.read(size - 8, 8), Some(vec![0; 8]));
            assert_eq!(image.read(size - 4, 8), None);
            assert_eq!(image.read(size, 0), Some(Vec::new()));
            assert_eq!(image.read(u64::MAX, 1), None);
            // A block in an undefined state, even inside a read that starts
            // in a present one.
            image.set_bat(chunk_ratio + 1, 1);
            assert_eq!(image.read(boundary - 4, 8), None);
            assert_eq!(image.read(boundary - 4, 4), Some(vec![0xCC; 4]));
        }
    }

    /// A clean ext4 file system with 4 KiB blocks, as the runtime formats
    /// its storage, with group 0's inode table at block `table` and the root
    /// directory at block `directory`.
    fn ext4(image: &mut Image, table: u64, directory: u64, archive: bool) {
        let mut superblock = vec![0; 1024];
        for (at, value) in [
            (0x0, 16),
            (0x4, (image.size / 4096) as u32),
            (0x18, 2),
            (0x28, 16),
            (0x4c, 1),
            (0x60, 0x42),
        ] {
            superblock[at..at + 4].copy_from_slice(&u32::to_le_bytes(value));
        }
        superblock[0x38..0x3c].copy_from_slice(&[0x53, 0xEF, 1, 0]);
        superblock[0x58..0x5a].copy_from_slice(&256u16.to_le_bytes());
        superblock[0x78..0x88].copy_from_slice(LABEL);
        image.place(1024, &superblock);
        image.place(4096 + 8, &(table as u32).to_le_bytes());
        let mut inode = vec![0; 256];
        inode[0..2].copy_from_slice(&0x41EDu16.to_le_bytes());
        inode[4..8].copy_from_slice(&4096u32.to_le_bytes());
        inode[0x20..0x24].copy_from_slice(&0x80000u32.to_le_bytes());
        // An extent header with one leaf: directory block 0.
        inode[0x28..0x34].copy_from_slice(&[0x0A, 0xF3, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0]);
        inode[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        inode[0x3c..0x40].copy_from_slice(&(directory as u32).to_le_bytes());
        image.place(table * 4096 + 256, &inode);
        // ".", then ".." or the archive spanning the rest of the block.
        let (inode, name): (u32, &[u8]) = if archive {
            (12, b"general.luks")
        } else {
            (2, b"..")
        };
        let mut entries = vec![0; 4096];
        entries[..12].copy_from_slice(&[2, 0, 0, 0, 12, 0, 1, 2, b'.', 0, 0, 0]);
        entries[12..16].copy_from_slice(&inode.to_le_bytes());
        entries[16..18].copy_from_slice(&(4096u16 - 12).to_le_bytes());
        entries[18..20].copy_from_slice(&[name.len() as u8, if archive { 1 } else { 2 }]);
        entries[20..20 + name.len()].copy_from_slice(name);
        image.place(directory * 4096, &entries);
    }

    #[test]
    fn the_runtime_storage_reads_as_its_controller_would_answer() {
        // An 8 GiB disk whose inode table is in payload block 1 and whose
        // root directory, at 4 GiB, is in payload block 4096: the first
        // after chunk 0's sector bitmap entry.
        let (table, directory) = (300, 4096 * 256);
        let fresh = Image::with(MIB, 512, 8 * GIB);
        assert_eq!(fresh.stopped(), Some(Stopped::NoArchive));
        let mut marker = Image::with(MIB, 512, 8 * GIB);
        marker.place(0, b"OBLIVION-RUNTIME-1\n0123456789abcdef0123456789abcdef\n");
        assert_eq!(marker.stopped(), Some(Stopped::NoArchive));
        let mut image = Image::with(MIB, 512, 8 * GIB);
        ext4(&mut image, table, directory, false);
        assert_eq!(image.stopped(), Some(Stopped::NoArchive));
        ext4(&mut image, table, directory, true);
        assert_eq!(image.stopped(), Some(Stopped::Locked));
        assert_eq!(image.bytes.len() as u64, BLOCK_AT + 3 * MIB);
        assert_eq!(image.bat(4097) & 0b111, 6);
        // M-104: not closed cleanly.
        let mut unclean = image.clone();
        unclean.place(1024 + 0x3a, &[0, 0]);
        assert_eq!(unclean.stopped(), Some(Stopped::NeedsRepair));
        // The directory's block undefined, never written, or at a reader
        // that ignored the interleaving's slot.
        for (slot, value) in [(4097, 1), (4097, 0), (4096, image.bat(4097))] {
            let mut changed = image.clone();
            changed.set_bat(slot, value);
            if slot == 4096 {
                // Payload block 4096 still reads from its own entry.
                assert_eq!(changed.stopped(), Some(Stopped::Locked));
            } else {
                assert_eq!(changed.stopped(), None, "{slot} {value}");
            }
        }
        // A file that is not a VHDX this reader understands.
        let mut log = image.clone();
        log.header(2 * HEADER, 2, [9; 16]);
        assert_eq!(log.stopped(), None);
    }

    #[test]
    fn a_file_system_made_by_mke2fs_reads_through_the_vhdx() {
        let paths = std::env::var_os("PATH").unwrap_or_default();
        let Some(tool) = std::env::split_paths(&paths)
            .flat_map(|directory| [directory.join("mke2fs"), directory.join("mkfs.ext4")])
            .find(|path| path.is_file())
        else {
            eprintln!("mke2fs not found: skipped");
            return;
        };
        let scratch = std::env::temp_dir().join(format!("oblivion-vhdx-{}", std::process::id()));
        // 300 more files spread the root directory past the inode tables,
        // into payload block 8 of a 64 MiB disk.
        for (archive, crowded) in [(false, false), (true, false), (false, true), (true, true)] {
            let root = scratch.join("root");
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join("general.luks.pending"), b"pending").unwrap();
            for index in 0..if crowded { 300 } else { 0 } {
                let name = format!("an-unrelated-file-with-a-long-name-{index}");
                std::fs::write(root.join(name), b"").unwrap();
            }
            if archive {
                std::fs::write(root.join("general.luks"), b"archive").unwrap();
            }
            let raw = scratch.join("storage.raw");
            let status = std::process::Command::new(&tool)
                .args(["-q", "-F", "-t", "ext4", "-b", "4096", "-m", "0", "-L"])
                .arg("OBLIVION-RUNTIME")
                .arg("-d")
                .arg(&root)
                .arg(&raw)
                .arg("64M")
                .status()
                .unwrap();
            assert!(status.success());
            let raw = std::fs::read(&raw).unwrap();
            let mut image = Image::with(MIB, 512, raw.len() as u64);
            for (index, block) in raw.chunks(MIB as usize).enumerate() {
                if block.iter().any(|byte| *byte != 0) {
                    image.place(index as u64 * MIB, block);
                }
            }
            let expected = if archive {
                Stopped::Locked
            } else {
                Stopped::NoArchive
            };
            assert_eq!(image.stopped(), Some(expected), "{archive} {crowded}");
            if crowded {
                assert_eq!(image.bat(8) & 0b111, 6);
            }
        }
        let _ = std::fs::remove_dir_all(&scratch);
    }
}
