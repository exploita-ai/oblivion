//! The stopped runtime's storage, read as its controller would answer (W-303).
use oblivion_wire::runtime_storage::{Stopped, probe};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

const TABLE: u64 = 8;
const DIRECTORY: u64 = 20;
const NODES: u64 = 40;
const BLOCKS: u64 = 64;
const INODES: u32 = 16;
const DIR: u8 = 2;
const FILE: u8 = 1;

fn check(image: &[u8]) -> Option<Stopped> {
    probe(|offset, buffer| {
        let start = usize::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
        let bytes = start
            .checked_add(buffer.len())
            .and_then(|end| image.get(start..end))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buffer.copy_from_slice(bytes);
        Ok(())
    })
}

fn put16(image: &mut [u8], at: u64, value: u16) {
    let at = at as usize;
    image[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(image: &mut [u8], at: u64, value: u32) {
    let at = at as usize;
    image[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

type Edit<T> = Box<dyn Fn(&mut T)>;

struct Image {
    block: u64,
    bytes: Vec<u8>,
}

impl Image {
    /// A clean OBLIVION-RUNTIME file system whose root directory holds ".",
    /// ".." and lost+found in one block, as mke2fs leaves it.
    fn new(log: u32) -> Self {
        let block = 1024u64 << log;
        let mut image = Self {
            block,
            bytes: vec![0; (block * BLOCKS) as usize],
        };
        let first = u32::from(block == 1024);
        image.superblock(0x0, INODES);
        image.superblock(0x4, BLOCKS as u32);
        image.superblock(0x14, first);
        image.superblock(0x18, log);
        image.superblock(0x28, INODES);
        put16(&mut image.bytes, 1024 + 0x38, 0xef53);
        put16(&mut image.bytes, 1024 + 0x3a, 1);
        image.superblock(0x4c, 1);
        put16(&mut image.bytes, 1024 + 0x58, 256);
        // filetype and extents.
        image.superblock(0x60, 0x42);
        image.bytes[1024 + 0x78..1024 + 0x88].copy_from_slice(b"OBLIVION-RUNTIME");
        // Group 0's descriptor, after the superblock's block.
        let descriptor = (u64::from(first) + 1) * block;
        put32(&mut image.bytes, descriptor + 0x8, TABLE as u32);
        image.root(1, &node(0, 4, &[leaf(0, 1, DIRECTORY)]));
        image.directory(DIRECTORY, &[("lost+found", 11, DIR)], false);
        image
    }

    fn superblock(&mut self, at: u64, value: u32) {
        put32(&mut self.bytes, 1024 + at, value);
    }

    fn inode(&self) -> u64 {
        TABLE * self.block + 256
    }

    /// Inode 2: a directory of `blocks` blocks mapped by `extents`.
    fn root(&mut self, blocks: u64, extents: &[u8]) {
        let inode = self.inode();
        put16(&mut self.bytes, inode, 0x41ed);
        put32(&mut self.bytes, inode + 0x4, (blocks * self.block) as u32);
        put32(&mut self.bytes, inode + 0x20, 0x80000);
        let at = (inode + 0x28) as usize;
        self.bytes[at..at + 60].copy_from_slice(&extents[..60]);
    }

    /// One directory block: ".", ".." and `entries`, the last spanning the
    /// rest of the block, before a checksum tail if `tail`.
    fn directory(&mut self, number: u64, entries: &[(&str, u32, u8)], tail: bool) {
        let mut all = vec![(".", 2, DIR), ("..", 2, DIR)];
        all.extend_from_slice(entries);
        let block = directory_block(self.block as usize, &all, tail);
        self.write(number, &block);
    }

    fn write(&mut self, number: u64, bytes: &[u8]) {
        let at = (number * self.block) as usize;
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// A further directory block, holding only `entries`.
    fn more(&mut self, number: u64, entries: &[(&str, u32, u8)]) {
        let block = directory_block(self.block as usize, entries, true);
        self.write(number, &block);
    }

    fn node_block(&mut self, number: u64, depth: u16, entries: &[[u8; 12]]) {
        let capacity = ((self.block - 12) / 12) as u16;
        let bytes = node(depth, capacity, entries);
        self.write(number, &bytes);
    }
}

fn directory_block(size: usize, entries: &[(&str, u32, u8)], tail: bool) -> Vec<u8> {
    let mut block = vec![0; size];
    let end = if tail { size - 12 } else { size };
    let mut at = 0;
    for (index, (name, inode, kind)) in entries.iter().enumerate() {
        let length = if index + 1 == entries.len() {
            end - at
        } else {
            (8 + name.len()).next_multiple_of(4)
        };
        put32(&mut block, at as u64, *inode);
        put16(&mut block, at as u64 + 4, length as u16);
        block[at + 6] = name.len() as u8;
        block[at + 7] = *kind;
        block[at + 8..at + 8 + name.len()].copy_from_slice(name.as_bytes());
        at += length;
    }
    if tail {
        put16(&mut block, end as u64 + 4, 12);
        block[end + 7] = 0xde;
    }
    block
}

fn node(depth: u16, capacity: u16, entries: &[[u8; 12]]) -> Vec<u8> {
    let mut bytes = vec![0; 12 + 12 * usize::from(capacity)];
    put16(&mut bytes, 0, 0xf30a);
    put16(&mut bytes, 2, entries.len() as u16);
    put16(&mut bytes, 4, capacity);
    put16(&mut bytes, 6, depth);
    for (index, entry) in entries.iter().enumerate() {
        bytes[12 + 12 * index..24 + 12 * index].copy_from_slice(entry);
    }
    bytes
}

fn leaf(logical: u32, length: u16, physical: u64) -> [u8; 12] {
    let mut entry = [0; 12];
    put32(&mut entry, 0, logical);
    put16(&mut entry, 4, length);
    put16(&mut entry, 6, (physical >> 32) as u16);
    put32(&mut entry, 8, physical as u32);
    entry
}

fn index(logical: u32, child: u64) -> [u8; 12] {
    let mut entry = [0; 12];
    put32(&mut entry, 0, logical);
    put32(&mut entry, 4, child as u32);
    put16(&mut entry, 8, (child >> 32) as u16);
    entry
}

fn locked(log: u32) -> Image {
    let mut image = Image::new(log);
    image.directory(
        DIRECTORY,
        &[("lost+found", 11, DIR), ("general.luks", 12, FILE)],
        false,
    );
    image
}

#[test]
fn storage_that_is_not_the_runtime_file_system_has_no_archive() {
    let mut image = locked(2);
    assert_eq!(check(&image.bytes), Some(Stopped::Locked));
    assert_eq!(check(&vec![0; 4096]), Some(Stopped::NoArchive));
    // A Mac/Linux storage before its first start holds only its marker.
    let mut marker = vec![0; 4096];
    marker[..19].copy_from_slice(b"OBLIVION-RUNTIME-1\n");
    assert_eq!(check(&marker), Some(Stopped::NoArchive));
    image.bytes[1024 + 0x87] = b'X';
    assert_eq!(check(&image.bytes), Some(Stopped::NoArchive));
    let mut image = locked(2);
    image.bytes[1024 + 0x38] = 0;
    assert_eq!(check(&image.bytes), Some(Stopped::NoArchive));
    // Unreadable storage proves nothing.
    assert_eq!(check(&[]), None);
    assert_eq!(check(&vec![0; 2047]), None);
}

#[test]
fn storage_that_was_not_closed_cleanly_needs_a_repair() {
    // runtime-prepare.py probe_disk, decided before anything else is read.
    for (at, value) in [
        (0x3a, 0),
        (0x3a, 2),
        (0x3a, 3),
        (0x60, 0x42 | 0x4),
        (0x64, 0x10000),
        (0xe8, 11),
    ] {
        for log in [0, 2] {
            let mut image = locked(log);
            if at == 0x3a {
                put16(&mut image.bytes, 1024 + at, value as u16);
            } else {
                image.superblock(at, value);
            }
            assert_eq!(check(&image.bytes), Some(Stopped::NeedsRepair), "{at:#x}");
            // The rest of the storage need not be readable.
            image.bytes.truncate(2048);
            assert_eq!(check(&image.bytes), Some(Stopped::NeedsRepair), "{at:#x}");
        }
    }
    // Other features and states leave a clean file system clean.
    let mut image = locked(2);
    image.superblock(0x64, 0xffff);
    image.superblock(0x5c, 0xffff_ffff);
    assert_eq!(check(&image.bytes), Some(Stopped::Locked));
}

#[test]
fn the_archive_in_the_root_directory_locks_oblivion() {
    for log in [0, 1, 2, 6] {
        assert_eq!(check(&Image::new(log).bytes), Some(Stopped::NoArchive));
        assert_eq!(check(&locked(log).bytes), Some(Stopped::Locked), "{log}");
        for (entries, expected) in [
            // Only the unfinished archive: a closed controller says none.
            (
                vec![("general.luks.pending", 12, FILE)],
                Some(Stopped::NoArchive),
            ),
            (vec![("general.luk", 12, FILE)], Some(Stopped::NoArchive)),
            (vec![("GENERAL.LUKS", 12, FILE)], Some(Stopped::NoArchive)),
            (vec![("general.luks", 0, FILE)], Some(Stopped::NoArchive)),
            (
                vec![
                    ("general.luks.pending", 12, FILE),
                    ("general.luks", 13, FILE),
                ],
                Some(Stopped::Locked),
            ),
            // Not a plain file: the controller is asked.
            (vec![("general.luks", 12, DIR)], None),
            (vec![("general.luks", 12, 7)], None),
            (vec![("general.luks", 12, 0)], None),
        ] {
            let mut image = Image::new(log);
            image.directory(DIRECTORY, &entries, true);
            assert_eq!(check(&image.bytes), expected, "{log} {entries:?}");
        }
    }
}

#[test]
fn every_block_of_the_root_directory_is_read() {
    let mut image = Image::new(2);
    image.root(
        3,
        &node(0, 4, &[leaf(2, 1, DIRECTORY + 9), leaf(0, 2, DIRECTORY)]),
    );
    image.more(DIRECTORY + 1, &[("other", 13, FILE)]);
    image.more(DIRECTORY + 9, &[("next", 14, FILE)]);
    assert_eq!(check(&image.bytes), Some(Stopped::NoArchive));
    image.more(
        DIRECTORY + 9,
        &[("next", 14, FILE), ("general.luks", 12, FILE)],
    );
    assert_eq!(check(&image.bytes), Some(Stopped::Locked));
    // Damage after the name, or the name twice, is unknown.
    image.more(
        DIRECTORY + 1,
        &[("other", 13, FILE), ("general.luks", 15, FILE)],
    );
    assert_eq!(check(&image.bytes), None);
    image.write(DIRECTORY + 1, &[0; 16]);
    assert_eq!(check(&image.bytes), None);
    // An htree block reads as one unused entry spanning the block, with its
    // index inside.
    let mut htree = vec![0xa5; 4096];
    htree[..8].copy_from_slice(&[0, 0, 0, 0, 0, 0x10, 0, 0]);
    image.write(DIRECTORY + 1, &htree);
    assert_eq!(check(&image.bytes), Some(Stopped::Locked));
    // Extents past the directory's size are checked, not read.
    let mut image = locked(2);
    image.root(
        1,
        &node(0, 4, &[leaf(0, 1, DIRECTORY), leaf(1, 1, BLOCKS + 5)]),
    );
    assert_eq!(check(&image.bytes), None);
    image.root(
        1,
        &node(0, 4, &[leaf(0, 1, DIRECTORY), leaf(1, 1, DIRECTORY + 1)]),
    );
    assert_eq!(check(&image.bytes), Some(Stopped::Locked));
    image.root(1, &node(0, 4, &[leaf(0, 4, DIRECTORY)]));
    assert_eq!(check(&image.bytes), Some(Stopped::Locked));
}

#[test]
fn extent_trees_of_any_depth_are_walked() {
    for log in [0, 2] {
        // Depth 1.
        let mut image = locked(log);
        image.root(2, &node(1, 4, &[index(0, NODES)]));
        image.node_block(
            NODES,
            0,
            &[leaf(0, 1, DIRECTORY + 1), leaf(1, 1, DIRECTORY)],
        );
        image.more(DIRECTORY + 1, &[("other", 13, FILE)]);
        assert_eq!(check(&image.bytes), Some(Stopped::Locked));
        // Depth 2, two branches.
        let mut image = Image::new(log);
        image.root(3, &node(2, 4, &[index(0, NODES), index(2, NODES + 1)]));
        image.node_block(NODES, 1, &[index(0, NODES + 2)]);
        image.node_block(NODES + 1, 1, &[index(2, NODES + 3)]);
        image.node_block(NODES + 2, 0, &[leaf(0, 2, DIRECTORY)]);
        image.node_block(NODES + 3, 0, &[leaf(2, 1, DIRECTORY + 5)]);
        image.more(DIRECTORY + 1, &[("other", 13, FILE)]);
        image.more(DIRECTORY + 5, &[("next", 14, FILE)]);
        assert_eq!(check(&image.bytes), Some(Stopped::NoArchive));
        image.more(DIRECTORY + 5, &[("general.luks", 12, FILE)]);
        assert_eq!(check(&image.bytes), Some(Stopped::Locked));
        // A node at the wrong depth, or one that points at itself.
        image.node_block(NODES + 1, 0, &[index(2, NODES + 3)]);
        assert_eq!(check(&image.bytes), None);
        image.node_block(NODES + 1, 1, &[index(2, NODES + 1)]);
        assert_eq!(check(&image.bytes), None);
        image.root(3, &node(2, 4, &[index(0, NODES), index(2, 0)]));
        assert_eq!(check(&image.bytes), None);
    }
    // Deeper than ext4 builds, or more nodes than a small directory needs.
    let mut image = locked(2);
    image.root(1, &node(6, 4, &[index(0, NODES)]));
    assert_eq!(check(&image.bytes), None);
    image.root(1, &node(2, 4, &[index(0, NODES); 4]));
    image.node_block(NODES, 1, &[index(0, NODES + 1); 20]);
    image.node_block(NODES + 1, 0, &[]);
    let mut reads = 0;
    let result = probe(|offset, buffer| {
        reads += 1;
        let at = offset as usize;
        buffer.copy_from_slice(&image.bytes[at..at + buffer.len()]);
        Ok(())
    });
    // The superblock, the descriptor, the inode and 64 nodes of 84.
    assert_eq!((result, reads), (None, 67));
}

#[test]
fn a_root_directory_this_cannot_read_is_unknown() {
    let edits: Vec<(&str, Edit<Image>)> = vec![
        (
            "no extents",
            Box::new(|image| {
                let inode = image.inode();
                put32(&mut image.bytes, inode + 0x20, 0);
            }),
        ),
        (
            "inline",
            Box::new(|image| {
                let inode = image.inode();
                put32(&mut image.bytes, inode + 0x20, 0x1008_0000);
            }),
        ),
        (
            "encrypted",
            Box::new(|image| {
                let inode = image.inode();
                put32(&mut image.bytes, inode + 0x20, 0x80800);
            }),
        ),
        (
            "not a directory",
            Box::new(|image| {
                let inode = image.inode();
                put16(&mut image.bytes, inode, 0x81a4);
            }),
        ),
        (
            "empty",
            Box::new(|image| {
                let inode = image.inode();
                put32(&mut image.bytes, inode + 0x4, 0);
            }),
        ),
        (
            "partial block",
            Box::new(|image| {
                let inode = image.inode();
                put32(&mut image.bytes, inode + 0x4, 4095);
            }),
        ),
        (
            "huge",
            Box::new(|image| {
                let inode = image.inode();
                put32(&mut image.bytes, inode + 0x6c, 1);
            }),
        ),
        (
            "hole",
            Box::new(|image| image.root(2, &node(0, 4, &[leaf(1, 1, DIRECTORY)]))),
        ),
        (
            "short",
            Box::new(|image| image.root(2, &node(0, 4, &[leaf(0, 1, DIRECTORY)]))),
        ),
        (
            "overlap",
            Box::new(|image| {
                image.root(
                    2,
                    &node(0, 4, &[leaf(0, 2, DIRECTORY), leaf(1, 1, DIRECTORY)]),
                )
            }),
        ),
        (
            "no extents listed",
            Box::new(|image| image.root(1, &node(0, 4, &[]))),
        ),
        (
            "zero length",
            Box::new(|image| image.root(1, &node(0, 4, &[leaf(0, 0, DIRECTORY)]))),
        ),
        (
            "uninitialized",
            Box::new(|image| image.root(1, &node(0, 4, &[leaf(0, 32769, DIRECTORY)]))),
        ),
        (
            "past the end",
            Box::new(|image| image.root(1, &node(0, 4, &[leaf(0, 1, BLOCKS)]))),
        ),
        (
            "over the end",
            Box::new(|image| image.root(1, &node(0, 4, &[leaf(0, 2, BLOCKS - 1)]))),
        ),
        (
            "high bits",
            Box::new(|image| image.root(1, &node(0, 4, &[leaf(0, 1, (1 << 32) | DIRECTORY)]))),
        ),
        (
            "superblock block",
            Box::new(|image| image.root(1, &node(0, 4, &[leaf(0, 1, 0)]))),
        ),
        (
            "bad magic",
            Box::new(|image| {
                let mut extents = node(0, 4, &[leaf(0, 1, DIRECTORY)]);
                extents[0] = 0;
                image.root(1, &extents);
            }),
        ),
        (
            "over capacity",
            Box::new(|image| {
                let mut extents = node(0, 4, &[leaf(0, 1, DIRECTORY)]);
                put16(&mut extents, 2, 5);
                image.root(1, &extents);
            }),
        ),
        (
            "capacity past the inode",
            Box::new(|image| image.root(1, &node(0, 5, &[leaf(0, 1, DIRECTORY)]))),
        ),
        (
            "uninitialized inodes",
            Box::new(|image| {
                put16(&mut image.bytes, image.block + 0x12, 1);
            }),
        ),
        (
            "table outside",
            Box::new(|image| {
                put32(&mut image.bytes, image.block + 0x8, BLOCKS as u32);
            }),
        ),
        (
            "table at zero",
            Box::new(|image| put32(&mut image.bytes, image.block + 0x8, 0)),
        ),
        (
            "no filetype",
            Box::new(|image| image.superblock(0x60, 0x40)),
        ),
        ("meta_bg", Box::new(|image| image.superblock(0x60, 0x52))),
        (
            "inline_data",
            Box::new(|image| image.superblock(0x60, 0x8042)),
        ),
        (
            "casefold",
            Box::new(|image| image.superblock(0x60, 0x20042)),
        ),
        ("encrypt", Box::new(|image| image.superblock(0x60, 0x10042))),
        ("dirdata", Box::new(|image| image.superblock(0x60, 0x1042))),
        ("block size", Box::new(|image| image.superblock(0x18, 7))),
        (
            "first data block",
            Box::new(|image| image.superblock(0x14, 1)),
        ),
        ("few blocks", Box::new(|image| image.superblock(0x4, 2))),
        ("few inodes", Box::new(|image| image.superblock(0x0, 1))),
        ("one per group", Box::new(|image| image.superblock(0x28, 1))),
        (
            "inode size",
            Box::new(|image| put16(&mut image.bytes, 1024 + 0x58, 100)),
        ),
        (
            "inode size large",
            Box::new(|image| put16(&mut image.bytes, 1024 + 0x58, 8192)),
        ),
        (
            "descriptor size",
            Box::new(|image| {
                image.superblock(0x60, 0xc2);
                put16(&mut image.bytes, 1024 + 0xfe, 32);
            }),
        ),
        (
            "blocks overflow",
            Box::new(|image| {
                image.superblock(0x60, 0xc2);
                put16(&mut image.bytes, 1024 + 0xfe, 64);
                image.superblock(0x150, u32::MAX);
            }),
        ),
    ];
    for (name, edit) in edits {
        let mut image = locked(2);
        edit(&mut image);
        assert_eq!(check(&image.bytes), None, "{name}");
    }
}

#[test]
fn directory_entries_out_of_bounds_are_unknown() {
    // lost+found, after "." and "..".
    const ENTRY: u64 = 2 * 12;
    let edits: Vec<(&str, Edit<[u8]>)> = vec![
        ("short record", Box::new(|block| put16(block, ENTRY + 4, 8))),
        ("zero record", Box::new(|block| put16(block, ENTRY + 4, 0))),
        (
            "unaligned record",
            Box::new(|block| put16(block, ENTRY + 4, 22)),
        ),
        (
            "record past the block",
            Box::new(|block| put16(block, ENTRY + 4, 4096)),
        ),
        (
            "name past the record",
            Box::new(|block| block[ENTRY as usize + 6] = 13),
        ),
        (
            "inode past the table",
            Box::new(|block| put32(block, ENTRY, INODES + 1)),
        ),
    ];
    for (name, edit) in edits {
        let mut image = locked(2);
        let at = (DIRECTORY * image.block) as usize;
        edit(&mut image.bytes[at..at + 4096]);
        assert_eq!(check(&image.bytes), None, "{name}");
    }
    // A 64 KiB block's single entry records its length as 0 or 65535.
    for length in [0, 65535] {
        let mut image = Image::new(6);
        let mut block = directory_block(65536, &[], false);
        put32(&mut block, 0, 0);
        put16(&mut block, 4, length);
        block[6] = 0;
        image.write(DIRECTORY, &block);
        assert_eq!(check(&image.bytes), Some(Stopped::NoArchive));
    }
}

#[test]
fn wide_file_systems_use_the_high_halves() {
    let mut image = locked(2);
    image.superblock(0x60, 0xc2);
    put16(&mut image.bytes, 1024 + 0xfe, 64);
    assert_eq!(check(&image.bytes), Some(Stopped::Locked));
    // The inode table's high half moves it outside the file system.
    put32(&mut image.bytes, image.block + 0x28, 1);
    assert_eq!(check(&image.bytes), None);
    put32(&mut image.bytes, image.block + 0x28, 0);
    // A larger file system reads the same.
    image.superblock(0x150, 1);
    assert_eq!(check(&image.bytes), Some(Stopped::Locked));
    // A narrow one ignores the high halves.
    let mut image = locked(2);
    put32(&mut image.bytes, image.block + 0x28, 1);
    image.superblock(0x150, 1);
    assert_eq!(check(&image.bytes), Some(Stopped::Locked));
}

#[test]
fn every_read_failure_is_unknown() {
    let image = locked(2);
    let mut reads = 0;
    let complete = probe(|offset, buffer| {
        reads += 1;
        let at = offset as usize;
        buffer.copy_from_slice(&image.bytes[at..at + buffer.len()]);
        Ok(())
    });
    assert_eq!(complete, Some(Stopped::Locked));
    for fail in 1..reads {
        let mut count = 0;
        let result = probe(|offset, buffer| {
            count += 1;
            if count > fail {
                return Err(io::ErrorKind::Other.into());
            }
            let at = offset as usize;
            buffer.copy_from_slice(&image.bytes[at..at + buffer.len()]);
            Ok(())
        });
        assert_eq!(result, None, "{fail}");
    }
}

#[test]
fn hostile_bytes_never_panic_or_loop() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut base = locked(2);
    base.root(2, &node(1, 4, &[index(0, NODES)]));
    base.node_block(
        NODES,
        0,
        &[leaf(0, 1, DIRECTORY + 1), leaf(1, 1, DIRECTORY)],
    );
    base.more(DIRECTORY + 1, &[("other", 13, FILE)]);
    assert_eq!(check(&base.bytes), Some(Stopped::Locked));
    let interesting: Vec<u64> = [1024..1024 + 0x100, 4096..4096 + 64]
        .into_iter()
        .flatten()
        .chain(base.inode()..base.inode() + 0x70)
        .chain(NODES * 4096..NODES * 4096 + 64)
        .chain(DIRECTORY * 4096..DIRECTORY * 4096 + 64)
        .collect();
    let mut image = base.bytes;
    for _ in 0..20000 {
        let mut changed = Vec::new();
        for _ in 0..1 + next() % 4 {
            let at = interesting[(next() % interesting.len() as u64) as usize] as usize;
            changed.push((at, image[at]));
            image[at] = next() as u8;
        }
        let mut reads = 0;
        let _ = probe(|offset, buffer| {
            reads += 1;
            // The descriptor, the inode, 64 nodes and 256 directory blocks.
            assert!(reads <= 323, "unbounded reads");
            let start = usize::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
            let bytes = start
                .checked_add(buffer.len())
                .and_then(|end| image.get(start..end))
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            buffer.copy_from_slice(bytes);
            Ok(())
        });
        for (at, byte) in changed.into_iter().rev() {
            image[at] = byte;
        }
    }
}

/// mke2fs from e2fsprogs, when this machine has it.
fn mke2fs() -> Option<PathBuf> {
    let paths = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&paths)
        .chain(
            [
                "/usr/sbin",
                "/sbin",
                "/opt/homebrew/opt/e2fsprogs/sbin",
                "/usr/local/opt/e2fsprogs/sbin",
            ]
            .map(PathBuf::from),
        )
        .flat_map(|directory| [directory.join("mke2fs"), directory.join("mkfs.ext4")])
        .find(|path| path.is_file())
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An image made as runtime-prepare.py makes the runtime's, populated from
/// `files`, with the ext4 features of Debian's mke2fs.conf plus `extra`.
fn made(tool: &Path, scratch: &Path, block: u32, extra: &str, files: &[&str]) -> Vec<u8> {
    let root = scratch.join("root");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    for name in files {
        std::fs::write(root.join(name), b"archive").unwrap();
    }
    let image = scratch.join("storage.raw");
    let _ = std::fs::remove_file(&image);
    let features = format!(
        "has_journal,extent,huge_file,flex_bg,metadata_csum,64bit,dir_nlink,extra_isize{extra}"
    );
    let configuration = scratch.join("mke2fs.conf");
    std::fs::write(
        &configuration,
        format!(
            "[defaults]\n\tbase_features = sparse_super,large_file,filetype,resize_inode,dir_index,ext_attr\n\
             \tdefault_mntopts = acl,user_xattr\n\tenable_periodic_fsck = 0\n\tblocksize = 4096\n\
             \tinode_size = 256\n\tinode_ratio = 16384\n\n[fs_types]\n\text4 = {{\n\t\tfeatures = {features}\n\t}}\n\
             \tsmall = {{\n\t\tinode_ratio = 4096\n\t}}\n"
        ),
    )
    .unwrap();
    let status = Command::new(tool)
        .env("MKE2FS_CONFIG", &configuration)
        .args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-m",
            "0",
            "-b",
            &block.to_string(),
        ])
        .args([
            "-L",
            "OBLIVION-RUNTIME",
            "-U",
            "00112233-4455-6677-8899-aabbccddeeff",
            "-d",
        ])
        .arg(&root)
        .arg(&image)
        .arg("64M")
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::read(&image).unwrap()
}

#[test]
fn file_systems_made_by_mke2fs_read_as_the_controller_would_answer() {
    let Some(tool) = mke2fs() else {
        eprintln!("mke2fs not found: skipped");
        return;
    };
    let scratch = Scratch(
        std::env::temp_dir().join(format!("oblivion-runtime-storage-{}", std::process::id())),
    );
    std::fs::create_dir_all(&scratch.0).unwrap();
    let many: Vec<String> = (0..400)
        .map(|index| format!("an-unrelated-file-with-a-long-name-{index:04}"))
        .collect();
    let mut crowded: Vec<&str> = many.iter().map(String::as_str).collect();
    for block in [4096, 1024] {
        for extra in [
            "",
            ",orphan_file",
            ",orphan_file,metadata_csum_seed",
            ",^metadata_csum,^64bit",
        ] {
            let case = format!("{block} {extra}");
            assert_eq!(
                check(&made(&tool, &scratch.0, block, extra, &[])),
                Some(Stopped::NoArchive),
                "{case}"
            );
            let mut image = made(&tool, &scratch.0, block, extra, &["general.luks"]);
            assert_eq!(check(&image), Some(Stopped::Locked), "{case}");
            image[1024 + 0x3a] = 0;
            assert_eq!(check(&image), Some(Stopped::NeedsRepair), "{case}");
            assert_eq!(
                check(&made(
                    &tool,
                    &scratch.0,
                    block,
                    extra,
                    &["general.luks.pending"]
                )),
                Some(Stopped::NoArchive),
                "{case}"
            );
            crowded.push("general.luks");
            assert_eq!(
                check(&made(&tool, &scratch.0, block, extra, &crowded)),
                Some(Stopped::Locked),
                "{case}"
            );
            crowded.pop();
            assert_eq!(
                check(&made(&tool, &scratch.0, block, extra, &crowded)),
                Some(Stopped::NoArchive),
                "{case}"
            );
        }
    }
}
