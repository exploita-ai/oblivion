//! What a stopped runtime's storage holds, found without starting it: the
//! answer its controller would give a command that only reads (L-107, M-104,
//! W-303). The controller formats the storage as ext4 labelled
//! OBLIVION-RUNTIME, mounts it at /var/lib/oblivion and keeps the archive in
//! that root directory as general.luks (runtime-prepare.py, general_image).
//! The probe reads through a callback: a raw file on macOS and Linux, a VHDX
//! on Windows. It never writes, bounds every read and loop, and answers None
//! for anything it does not fully understand, so that the caller starts the
//! runtime and asks it instead.
//! https://docs.kernel.org/filesystems/ext4/
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stopped {
    /// Never formatted, or formatted without an archive: the controller
    /// formats the storage on its first start and creates the archive when
    /// oblivion first runs.
    NoArchive,
    /// The archive exists and its storage was closed cleanly: Oblivion is
    /// locked.
    Locked,
    /// Not closed cleanly, as after a crash: the next start finds the backing
    /// in recovery, and Oblivion cannot unlock before oblivion repair-backing
    /// (M-104).
    NeedsRepair,
}

/// The archive's name in the root directory. A closed controller says no
/// archive exists while only its unfinished general.luks.pending does
/// (general_incomplete), so that file needs no lookup.
const ARCHIVE: &[u8] = b"general.luks";
/// The largest root directory read: the runtime's holds a few entries.
const DIRECTORY_LIMIT: u64 = 1024 * 1024;
/// Extent tree blocks read, and extents kept, for that directory.
const NODE_LIMIT: usize = 64;
const EXTENT_LIMIT: usize = 512;
const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_64BIT: u32 = 0x80;
/// Features that leave the superblock, the first group descriptor, inode 2
/// and its directory blocks laid out as this probe reads them: filetype,
/// extents, 64bit, mmp, flex_bg, ea_inode, csum_seed and large_dir. A journal
/// that needs recovery is a repair, decided before.
const INCOMPAT_READABLE: u32 =
    INCOMPAT_FILETYPE | 0x40 | INCOMPAT_64BIT | 0x100 | 0x200 | 0x400 | 0x2000 | 0x4000;

/// `read` fills the buffer from that byte offset of the virtual disk.
pub fn probe(mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>) -> Option<Stopped> {
    let mut superblock = [0; 1024];
    read(1024, &mut superblock).ok()?;
    if superblock[0x38..0x3a] != [0x53, 0xef] || superblock[0x78..0x88] != *b"OBLIVION-RUNTIME" {
        return Some(Stopped::NoArchive);
    }
    // runtime-prepare.py probe_disk: not marked clean, a journal to replay,
    // or orphans to clean up.
    if u16_at(&superblock, 0x3a) != 1
        || u32_at(&superblock, 0x60) & 0x4 != 0
        || u32_at(&superblock, 0x64) & 0x10000 != 0
        || u32_at(&superblock, 0xe8) != 0
    {
        return Some(Stopped::NeedsRepair);
    }
    let found = Filesystem::new(&superblock)?.root_lists(&mut read, ARCHIVE)?;
    Some(if found {
        Stopped::Locked
    } else {
        Stopped::NoArchive
    })
}

struct Filesystem {
    block: u64,
    blocks: u64,
    first_data_block: u64,
    inodes: u32,
    inode_size: u64,
    descriptor: usize,
    wide: bool,
}

impl Filesystem {
    fn new(superblock: &[u8]) -> Option<Self> {
        let log = u32_at(superblock, 0x18);
        let incompat = u32_at(superblock, 0x60);
        if log > 6 || incompat & INCOMPAT_FILETYPE == 0 || incompat & !INCOMPAT_READABLE != 0 {
            return None;
        }
        let block = 1024u64 << log;
        let wide = incompat & INCOMPAT_64BIT != 0;
        let high = |at| {
            if wide {
                u64::from(u32_at(superblock, at)) << 32
            } else {
                0
            }
        };
        let blocks = u64::from(u32_at(superblock, 0x4)) | high(0x150);
        let first_data_block = u64::from(u32_at(superblock, 0x14));
        let inodes = u32_at(superblock, 0x0);
        let per_group = u32_at(superblock, 0x28);
        let inode_size = match u32_at(superblock, 0x4c) {
            0 => 128,
            _ => u64::from(u16_at(superblock, 0x58)),
        };
        let descriptor = if wide {
            usize::from(u16_at(superblock, 0xfe))
        } else {
            32
        };
        if first_data_block != u64::from(block == 1024)
            || blocks <= first_data_block + 2
            || blocks.checked_mul(block).is_none()
            || per_group < 2
            || inodes < per_group
            || !inode_size.is_power_of_two()
            || !(128..=block).contains(&inode_size)
            || !descriptor.is_power_of_two()
            || !(32..=1024).contains(&descriptor)
            || wide && descriptor < 64
        {
            return None;
        }
        Some(Self {
            block,
            blocks,
            first_data_block,
            inodes,
            inode_size,
            descriptor,
            wide,
        })
    }

    /// Whether the root directory, inode 2, names `name` as a regular file.
    fn root_lists(
        &self,
        read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
        name: &[u8],
    ) -> Option<bool> {
        // Group 0's descriptor follows the superblock's block.
        let mut descriptor = vec![0; self.descriptor];
        read((self.first_data_block + 1) * self.block, &mut descriptor).ok()?;
        let high = if self.wide {
            u64::from(u32_at(&descriptor, 0x28)) << 32
        } else {
            0
        };
        let table = u64::from(u32_at(&descriptor, 0x8)) | high;
        // INODE_UNINIT: group 0 always holds initialized inodes.
        if u16_at(&descriptor, 0x12) & 0x1 != 0 || !self.inside(table) {
            return None;
        }
        // Inode 2 is the second entry of group 0's table.
        let mut inode = [0; 128];
        read(table * self.block + self.inode_size, &mut inode).ok()?;
        let flags = u32_at(&inode, 0x20);
        let size = u64::from(u32_at(&inode, 0x4)) | u64::from(u32_at(&inode, 0x6c)) << 32;
        // A directory mapped by extents, neither inline nor encrypted.
        if u16_at(&inode, 0x0) & 0xf000 != 0x4000
            || flags & 0x80000 == 0
            || flags & (0x1000_0000 | 0x800) != 0
            || size == 0
            || size % self.block != 0
            || size > DIRECTORY_LIMIT
        {
            return None;
        }
        let count = size / self.block;
        let mut extents = Vec::new();
        self.extents(read, &inode[0x28..0x64], None, &mut 0, &mut extents)?;
        extents.sort_unstable_by_key(|extent| extent.0);
        // Every block of the directory, mapped exactly once.
        let mut blocks = Vec::new();
        for (logical, length, physical) in extents {
            if logical >= count {
                break;
            }
            if logical != blocks.len() as u64 {
                return None;
            }
            let length = length.min(count - logical);
            blocks.extend((0..length).map(|index| physical + index));
        }
        if blocks.len() as u64 != count {
            return None;
        }
        // Read all of it, so that damage after the name is not missed.
        let mut found = 0;
        let mut buffer = vec![0; self.block as usize];
        for block in blocks {
            read(block * self.block, &mut buffer).ok()?;
            found += lists(&buffer, name, self.inodes)?;
        }
        match found {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    /// The leaf extents under one extent tree node, depth first.
    fn extents(
        &self,
        read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
        node: &[u8],
        depth: Option<u16>,
        nodes: &mut usize,
        extents: &mut Vec<(u64, u64, u64)>,
    ) -> Option<()> {
        let entries = usize::from(u16_at(node, 2));
        let capacity = usize::from(u16_at(node, 4));
        let level = u16_at(node, 6);
        if u16_at(node, 0) != 0xf30a
            || entries > capacity
            || 12 + 12 * capacity > node.len()
            || level > 5
            || depth.is_some_and(|depth| depth != level)
        {
            return None;
        }
        for entry in node[12..].chunks_exact(12).take(entries) {
            let logical = u64::from(u32_at(entry, 0));
            if level == 0 {
                let length = u64::from(u16_at(entry, 4));
                let physical = u64::from(u32_at(entry, 8)) | u64::from(u16_at(entry, 6)) << 32;
                // A length over 32768 marks an uninitialized extent, which a
                // directory never has.
                if length == 0
                    || length > 32768
                    || !self.inside(physical)
                    || physical + length > self.blocks
                    || extents.len() == EXTENT_LIMIT
                {
                    return None;
                }
                extents.push((logical, length, physical));
                continue;
            }
            let child = u64::from(u32_at(entry, 4)) | u64::from(u16_at(entry, 8)) << 32;
            *nodes += 1;
            if *nodes > NODE_LIMIT || !self.inside(child) {
                return None;
            }
            let mut block = vec![0; self.block as usize];
            read(child * self.block, &mut block).ok()?;
            self.extents(read, &block, Some(level - 1), nodes, extents)?;
        }
        Some(())
    }

    fn inside(&self, block: u64) -> bool {
        block > self.first_data_block && block < self.blocks
    }
}

/// How many entries of one directory block name `name`, read entry by entry
/// as a linear directory: None if one of them is not a regular file. Unused
/// entries and checksum tails have inode 0, and an htree block keeps its index
/// inside entries this steps over.
fn lists(block: &[u8], name: &[u8], inodes: u32) -> Option<usize> {
    let mut found = 0;
    let mut at = 0;
    while at < block.len() {
        let entry = block.get(at..at + 8)?;
        let inode = u32_at(entry, 0);
        let length = match usize::from(u16_at(entry, 4)) {
            // How a 64 KiB block's single entry records its length.
            0 | 65535 if block.len() == 65536 => 65536,
            length => length,
        };
        let name_length = usize::from(entry[6]);
        if length < 12
            || length % 4 != 0
            || 8 + name_length > length
            || at + length > block.len()
            || inode > inodes
        {
            return None;
        }
        if inode != 0 && block[at + 8..at + 8 + name_length] == *name {
            // 1: a regular file.
            if entry[7] != 1 {
                return None;
            }
            found += 1;
        }
        at += length;
    }
    Some(found)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}
