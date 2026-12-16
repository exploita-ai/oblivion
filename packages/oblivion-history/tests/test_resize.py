import importlib.util
from pathlib import Path
import struct
import unittest

HISTORY = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("resize", HISTORY.parent / "oblivion-host/guest/resize.py")
resize = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resize)

MIB = 1024 * 1024


def superblock(blocks, block_size=4096, per_group=32768, inodes=32768, first=0):
    """An ext4 superblock with 64-bit descriptors, as mkfs.ext4 makes for a Safe."""
    value = bytearray(1024)
    struct.pack_into("<I", value, 0x04, blocks & 0xFFFFFFFF)
    struct.pack_into("<I", value, 0x14, first)
    struct.pack_into("<I", value, 0x18, {1024: 0, 4096: 2}[block_size])
    struct.pack_into("<I", value, 0x20, per_group)
    struct.pack_into("<I", value, 0x28, inodes)
    struct.pack_into("<H", value, 0x38, 0xEF53)
    struct.pack_into("<H", value, 0x58, 256)
    struct.pack_into("<I", value, 0x60, 0x80)
    struct.pack_into("<H", value, 0xCE, 77)
    struct.pack_into("<H", value, 0xFE, 64)
    struct.pack_into("<I", value, 0x150, blocks >> 32)
    return bytes(value)


class Measured(unittest.TestCase):
    def test_a_filesystem_that_fills_its_device_is_accepted(self):
        self.assertEqual(resize.measured(642 * MIB, superblock(642 * 256)), 642 * MIB)

    def test_the_small_last_group_resize2fs_leaves_out_is_accepted(self):
        # 16 + 640 + 2..8 MiB failed every time on Windows (W-401): the
        # filesystem ends at the last full group, 640 MiB.
        for extra in range(1, 9):
            device = (640 + extra) * MIB
            self.assertEqual(resize.measured(device, superblock(640 * 256)), 640 * MIB, extra)
        # 1 KiB blocks: groups of 8 MiB, first data block 1.
        sb = superblock(512 * 1024 + 1, block_size=1024, per_group=8192, inodes=2048, first=1)
        self.assertEqual(resize.measured(512 * MIB + 100 * 1024, sb), (512 * 1024 + 1) * 1024)

    def test_a_resize_that_did_not_happen_is_refused(self):
        for device in (658 * MIB, 700 * MIB, 2032 * MIB):
            with self.assertRaises(resize.Failed) as failure:
                resize.measured(device, superblock(620 * 256))
            self.assertEqual(failure.exception.step, 4)

    def test_a_gap_that_is_not_one_small_last_group_is_refused(self):
        # Ends inside a group, or leaves out a last group big enough to keep.
        for blocks, device in ((641 * 256, 644 * MIB), (640 * 256, 660 * MIB), (512 * 256, 640 * MIB + 4096)):
            with self.assertRaises(resize.Failed):
                resize.measured(device, superblock(blocks))

    def test_a_device_without_ext4_is_refused(self):
        with self.assertRaises(ValueError):
            resize.measured(642 * MIB, bytes(1024))


if __name__ == "__main__":
    unittest.main()
