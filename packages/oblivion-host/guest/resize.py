#!/usr/bin/python3
"""Offline growth of a candidate vault. Never mount it or start session services."""
import fcntl
import os
import struct
import subprocess
import time


class Failed(Exception):
    """The step that failed: 1 and 3 check the filesystem, 2 enlarges it, 4
    finds it smaller than its device. The host says which (W-301)."""

    def __init__(self, step):
        super().__init__(step)
        self.step = step


def resize(device):
    if os.path.ismount("/vault") or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise ValueError("maintenance_isolation_required")
    for step, (command, accepted) in enumerate([
        (["/usr/sbin/e2fsck", "-p", "-f", device], (0, 1)),
        (["/usr/sbin/resize2fs", device], (0,)),
        (["/usr/sbin/e2fsck", "-p", "-f", device], (0, 1)),
    ], start=1):
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=360, check=False)
        if result.returncode not in accepted:
            raise Failed(step)
    with open(device, "rb", buffering=0) as handle:
        device_bytes = struct.unpack("Q", fcntl.ioctl(handle, 0x80081272, bytes(8)))[0]
        handle.seek(1024)
        filesystem_bytes = measured(device_bytes, handle.read(1024))
        os.fsync(handle.fileno())
        return struct.pack("!QQ", device_bytes, filesystem_bytes)


def measured(device_bytes, superblock):
    """The size of the enlarged filesystem, or Failed(4) if it does not reach
    the end of its device. resize2fs leaves out a last block group that is
    too small for its own bitmaps and inode table (its rule: fewer blocks than
    that overhead plus 50), so the filesystem may then end up to a few MiB
    before the device. Exactly that gap is accepted, nothing else (W-401)."""
    def field(form, offset):
        return struct.unpack_from(form, superblock, offset)[0]

    if field("<H", 0x38) != 0xEF53:
        raise ValueError("invalid_filesystem")
    wide = field("<I", 0x60) & 0x80
    blocks = field("<I", 4) + (field("<I", 0x150) << 32 if wide else 0)
    block_size = 1024 << field("<I", 0x18)
    filesystem_bytes = blocks * block_size
    if 0 <= device_bytes - filesystem_bytes < block_size:
        return filesystem_bytes
    first, per_group = field("<I", 0x14), field("<I", 0x20)
    device_blocks = device_bytes // block_size
    if per_group == 0 or device_blocks <= first:
        raise Failed(4)
    rest = (device_blocks - first) % per_group
    groups = -(-(device_blocks - first) // per_group)
    descriptor = field("<H", 0xFE) if wide and field("<H", 0xFE) else 32
    # The largest overhead resize2fs can count for a last group: bitmaps,
    # inode table and a backup of the superblock and group descriptors.
    overhead = (2 + -(-field("<I", 0x28) * field("<H", 0x58) // block_size)
                + 1 + -(-groups * descriptor // block_size) + field("<H", 0xCE))
    if rest and blocks == device_blocks - rest and rest < overhead + 50:
        return filesystem_bytes
    raise Failed(4)


if __name__ == "__main__":
    port = "/dev/virtio-ports/oblivion.resize"
    for _ in range(600):
        if os.path.exists(port):
            break
        time.sleep(0.1)
    with open(port, "wb", buffering=0) as channel:
        try:
            result = resize("/dev/vdb")
        except Failed as failure:
            result = struct.pack("!QQ", 0, failure.step)
        except (OSError, ValueError, struct.error, subprocess.TimeoutExpired):
            result = bytes(16)
        channel.write(result)
