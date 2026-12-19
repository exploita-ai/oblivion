#!/usr/bin/python3
"""Online growth of the mounted Safe vault. Root-only, fixed port and device."""
import fcntl
import importlib.util
import os
import re
import select
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

READY = b"OBG1\n"
DEVICE = "/dev/vdb"
PORT = r"/dev/virtio-ports/oblivion\.grow\.[0-9a-f]{32}"
REAL = r"/dev/vport[0-9]+p[0-9]+"
IOCTL = 0x80081272


class Failed(Exception):
    """2 enlarges the filesystem, 4 finds it smaller than its device."""

    def __init__(self, step):
        super().__init__(step)
        self.step = step


def measured(device_bytes, superblock):
    # resize.py owns the exact last-group rule (W-401), shared offline and online.
    spec = importlib.util.spec_from_file_location("oblivion_resize", Path(__file__).with_name("resize.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        return module.measured(device_bytes, superblock)
    except module.Failed as failure:
        raise Failed(failure.step) from None


def ram_only(cmdline=None):
    if cmdline is None:
        with open("/proc/cmdline", encoding="ascii") as source:
            cmdline = source.read()
    return "oblivion.ram=1" in cmdline.split()


def mounted_vault(mountinfo=None):
    """Whether /vault is the read-write ext4 mounted from the Safe vault."""
    if mountinfo is None:
        with open("/proc/self/mountinfo", encoding="utf-8") as source:
            mountinfo = source.read()
    for line in mountinfo.splitlines():
        left, separator, right = line.partition(" - ")
        if not separator:
            continue
        fields = left.split()
        after = right.split()
        if len(fields) < 6 or len(after) < 2 or fields[4] != "/vault":
            continue
        return ("rw" in fields[5].split(",") and after[0] == "ext4"
                and after[1] == DEVICE)
    return False


def device_bytes(device):
    with open(device, "rb", buffering=0) as handle:
        return struct.unpack("Q", fcntl.ioctl(handle, IOCTL, bytes(8)))[0]


def wait_for_device(device, expected, deadline, pause=0.1):
    while True:
        if device_bytes(device) == expected:
            return
        if time.monotonic() >= deadline:
            raise Failed(4)
        time.sleep(pause)


def resize(device, expected, size=None, run=None, wait=None):
    """Expand the mounted filesystem after the host refreshed the block device."""
    if ram_only() or not mounted_vault():
        raise ValueError("online_grow_requires_the_mounted_safe")
    if not 0 < expected < (1 << 50):
        raise ValueError("invalid_device_size")
    size = size or device_bytes
    run = run or subprocess.run
    wait = wait or wait_for_device
    wait(device, expected, time.monotonic() + 30)
    try:
        result = run(["/usr/sbin/resize2fs", device], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     timeout=600, check=False)
    except subprocess.TimeoutExpired:
        raise Failed(2) from None
    if result.returncode != 0:
        raise Failed(2)
    with open(device, "rb", buffering=0) as handle:
        actual = size(device)
        if actual != expected:
            raise Failed(4)
        handle.seek(1024)
        filesystem_bytes = measured(actual, handle.read(1024))
        os.fsync(handle.fileno())
        return struct.pack("!QQ", actual, filesystem_bytes)


def read_exact(fd, size, timeout=60):
    deadline = time.monotonic() + timeout
    result = bytearray()
    while len(result) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise ValueError("grow_request_timeout")
        chunk = os.read(fd, size - len(result))
        if not chunk:
            raise EOFError()
        result.extend(chunk)
    return bytes(result)


def valid_port(path):
    if not re.fullmatch(PORT, path):
        raise ValueError("invalid_grow_port")
    device = os.path.realpath(path)
    if not re.fullmatch(REAL, device):
        raise ValueError("invalid_grow_port")
    with open(f"/sys/class/virtio-ports/{os.path.basename(device)}/name", encoding="ascii") as source:
        if source.read().strip() != os.path.basename(path):
            raise ValueError("invalid_grow_port")
    return device


def serve(path):
    device = valid_port(path)
    if ram_only() or not mounted_vault():
        raise ValueError("online_grow_requires_the_mounted_safe")
    with open(device, "r+b", buffering=0) as stream:
        if not stat.S_ISCHR(os.fstat(stream.fileno()).st_mode):
            raise ValueError("invalid_grow_port")
        stream.write(READY)
        command = read_exact(stream.fileno(), 9)
        if command[:1] != b"G":
            raise ValueError("invalid_grow_request")
        expected, = struct.unpack("!Q", command[1:])
        try:
            report = resize(DEVICE, expected)
        except Failed as failure:
            report = struct.pack("!QQ", 0, failure.step)
        except (OSError, ValueError, struct.error, subprocess.TimeoutExpired):
            report = bytes(16)
        stream.write(report)


def main():
    if os.geteuid() != 0 or len(sys.argv) != 2:
        raise ValueError("invalid_grow_service")
    serve(sys.argv[1])


if __name__ == "__main__":
    main()
