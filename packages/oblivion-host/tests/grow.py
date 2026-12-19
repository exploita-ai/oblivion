#!/usr/bin/env python3
"""Exercise the online Safe filesystem grow helper without a VM or block device."""
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("grow", Path(__file__).resolve().parents[1] / "guest/grow.py")
grow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(grow)
MIB = 1024 * 1024

MOUNTINFO = """\
42 31 0:39 / / rw,relatime shared:1 - ext4 /dev/vdb rw,nodev,nosuid,noatime
43 42 0:45 / /vault rw,nosuid,nodev,noatime shared:2 - ext4 /dev/vdb rw
"""


def superblock(blocks, block_size=4096, per_group=32768, inodes=32768, first=0):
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


class Mounted(unittest.TestCase):
    def test_only_the_rw_ext4_vault_device_is_accepted(self):
        self.assertTrue(grow.mounted_vault(MOUNTINFO))
        self.assertFalse(grow.mounted_vault(MOUNTINFO.replace("rw,nosuid", "ro,nosuid")))
        self.assertFalse(grow.mounted_vault(MOUNTINFO.replace("/dev/vdb rw", "/dev/vdc rw")))
        self.assertFalse(grow.mounted_vault(MOUNTINFO.replace("ext4 /dev/vdb", "xfs /dev/vdb")))
        self.assertFalse(grow.mounted_vault(MOUNTINFO.replace("/vault", "/other")))
        self.assertFalse(grow.mounted_vault(""))
        self.assertTrue(grow.ram_only("quiet ro oblivion.ram=1"))
        self.assertFalse(grow.ram_only("quiet ro"))

    def test_resize_requires_the_ram_safe_to_be_excluded(self):
        original_ram, original_mount = grow.ram_only, grow.mounted_vault
        self.addCleanup(setattr, grow, "ram_only", original_ram)
        self.addCleanup(setattr, grow, "mounted_vault", original_mount)
        grow.ram_only = lambda: False
        grow.mounted_vault = lambda: False
        with self.assertRaises(ValueError):
            grow.resize("/dev/vdb", MIB, size=lambda device: MIB, run=lambda *a, **k: None, wait=lambda *a: None)
        grow.ram_only = lambda: True
        with self.assertRaises(ValueError):
            grow.resize("/dev/vdb", MIB, size=lambda device: MIB, run=lambda *a, **k: None, wait=lambda *a: None)


class Resize(unittest.TestCase):
    def setUp(self):
        original_ram, original_mount = grow.ram_only, grow.mounted_vault
        self.addCleanup(setattr, grow, "ram_only", original_ram)
        self.addCleanup(setattr, grow, "mounted_vault", original_mount)
        grow.ram_only = lambda: False
        grow.mounted_vault = lambda: True
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.device = os.path.join(self.directory.name, "vdb")
        with open(self.device, "wb") as handle:
            handle.truncate(MIB)
            handle.seek(1024)
            handle.write(superblock(256))

    def test_online_resize_returns_device_and_filesystem_sizes(self):
        calls = []

        def run(command, **options):
            calls.append((command, options))
            return subprocess.CompletedProcess(command, 0)

        def wait(device, expected, deadline):
            self.assertEqual((device, expected), (self.device, MIB))

        report = grow.resize(self.device, MIB, size=lambda device: MIB, run=run, wait=wait)
        self.assertEqual(report, struct.pack("!QQ", MIB, MIB))
        self.assertEqual(calls[0][0], ["/usr/sbin/resize2fs", self.device])
        self.assertEqual(calls[0][1]["timeout"], 600)

    def test_resize_failure_and_timeout_are_reported_as_step_two(self):
        for result in (subprocess.CompletedProcess([], 1), subprocess.TimeoutExpired([], 600)):
            def run(command, **options):
                if isinstance(result, Exception):
                    raise result
                return result

            with self.assertRaises(grow.Failed) as failure:
                grow.resize(self.device, MIB, size=lambda device: MIB, run=run, wait=lambda *a: None)
            self.assertEqual(failure.exception.step, 2)

    def test_a_device_or_filesystem_that_did_not_reach_the_target_fails_step_four(self):
        with self.assertRaises(grow.Failed) as failure:
            grow.resize(self.device, MIB, size=lambda device: MIB - 4096,
                        run=lambda *a, **k: subprocess.CompletedProcess([], 0), wait=lambda *a: None)
        self.assertEqual(failure.exception.step, 4)
        with open(self.device, "r+b") as handle:
            handle.seek(1024)
            handle.write(superblock(128))
        with self.assertRaises(grow.Failed) as failure:
            grow.resize(self.device, MIB, size=lambda device: MIB,
                        run=lambda *a, **k: subprocess.CompletedProcess([], 0), wait=lambda *a: None)
        self.assertEqual(failure.exception.step, 4)
        with self.assertRaises(ValueError):
            grow.resize(self.device, 0, size=lambda device: MIB)


if __name__ == "__main__":
    unittest.main()
