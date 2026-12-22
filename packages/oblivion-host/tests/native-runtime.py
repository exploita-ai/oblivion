"""Production native-runtime selection against actual temporary sysfs trees."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid

HOST = Path(__file__).resolve().parents[1] / "host"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HOST / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prepare = load("runtime_prepare", "runtime-prepare.py")
bootstrap = load("runtime_bootstrap", "runtime-auth.py")
relay = load("runtime_relay", "control-relay.py")
IDENTITY = uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")


class Sysfs:
    def __init__(self, root):
        self.root = root
        self.blocks = root / "class/block"
        self.blocks.mkdir(parents=True)
        self.controller = root / "devices/platform/VMBUS:00" / str(IDENTITY)
        self.controller.mkdir(parents=True)
        drivers = root / "bus/vmbus/drivers/hv_storvsc"
        drivers.mkdir(parents=True)
        devices = root / "bus/vmbus/devices"
        devices.mkdir()
        (devices / str(IDENTITY)).symlink_to(self.controller, target_is_directory=True)
        (self.controller / "driver").symlink_to(drivers, target_is_directory=True)
        (self.controller / "class_id").write_text(prepare.SCSI_CLASS + "\n")
        (self.controller / "device_id").write_text("{" + str(IDENTITY) + "}\n")

    def disk(self, name="sdb", host=7, lun=1, controller=None, kind="0"):
        controller = controller or self.controller
        scsi = controller / f"host{host}/target{host}:0:0/{host}:0:0:{lun}"
        block = scsi / "block" / name
        block.mkdir(parents=True)
        (scsi / "type").write_text(kind + "\n")
        (block / "device").symlink_to(scsi, target_is_directory=True)
        (block / "ro").write_text("0\n")
        (block / "size").write_text(str(8 * 1024**3 // 512) + "\n")
        (block / "dev").write_text("8:16\n")
        (block / "holders").mkdir()
        (self.blocks / name).symlink_to(block, target_is_directory=True)
        return block


class NativeRuntime(unittest.TestCase):
    def test_hcs_profile_uses_the_same_private_token_path_as_qemu(self):
        with tempfile.TemporaryDirectory() as directory:
            token = Path(directory) / "token"
            token.write_bytes(bytes(range(32)))
            token.chmod(0o600)
            for backend in ["apple-vz", "qemu-kvm", "hcs-hyperv"]:
                arguments = ["oblivion.runtime=1", f"oblivion.runtime-backend={backend}", f"oblivion.runtime-id={IDENTITY.hex}"]
                self.assertEqual(bootstrap.profile(arguments), backend)
                self.assertEqual(prepare.profile(arguments), (backend, IDENTITY))
                value = relay.runtime_token(arguments, token)
                if backend == "apple-vz":
                    self.assertIsNone(value)
                else:
                    self.assertEqual(value, bytearray(range(32)))
                    value[:] = bytes(32)
            token.unlink()
            for backend in ["qemu-kvm", "hcs-hyperv"]:
                with self.assertRaises(FileNotFoundError):
                    relay.runtime_token(["oblivion.runtime=1", f"oblivion.runtime-backend={backend}"], token)

    def test_runtime_defaults_fit_many_safes_in_the_archive_and_controller(self):
        defaults = json.loads((HOST.parents[2] / "script/oblivion/live-controller.json").read_text())
        for size, general, fresh in ((16 * 1024**3, 15872, 30), (13_107_200_000, 11988, 23)):
            config = prepare.runtime_config(json.loads(json.dumps(defaults)), size, Path("/var/lib/oblivion"))
            self.assertEqual(config["session_mib"], 512)
            self.assertEqual(config["ephemeral_mib"], 512)
            self.assertEqual(config["general_mib"], general)
            # Fresh 512 MiB Safes fit the archive with its 64 MiB reserve.
            self.assertGreaterEqual(general * 1024**2, fresh * 512 * 1024**2 + 64 * 1024**2)
            self.assertEqual(config["vm"]["memory_mib"], 2048)
            self.assertEqual(config["vm"]["dynamic_memory"], {
                "enabled": True, "documents_keep_mib": 1024, "free_page_reporting": True,
            })
            self.assertEqual(config["gateway"]["dynamic_memory"], {
                "enabled": True, "free_page_reporting": True,
            })

    def test_an_enlarged_disk_leaves_its_filesystem_the_inode_tables_of_the_new_space(self):
        defaults = json.loads((HOST.parents[2] / "script/oblivion/live-controller.json").read_text())
        for size, general in ((16 * 1024**3, 15872), (50 * 1024**3, 50144), (1024**4, 1031936)):
            config = prepare.runtime_config(json.loads(json.dumps(defaults)), size, Path("/var/lib/oblivion"))
            self.assertEqual(config["general_mib"], general)
            # A 16 GiB filesystem made by mke2fs and grown online keeps 1/64
            # of the added space for inode tables, beside its first 384 MiB.
            if size > 16 * 1024**3:
                grown = 384 + (size // 1024**2 - 16384) // 64
                self.assertLessEqual(general, size // 1024**2 - grown)

    def test_unknown_or_ambiguous_backend_is_rejected(self):
        for arguments in [
            [], ["oblivion.runtime=1"],
            ["oblivion.runtime=1", "oblivion.runtime-backend=unknown"],
            ["oblivion.runtime=1", "oblivion.runtime-backend=hcs-hyperv", "oblivion.runtime-backend=qemu-kvm"],
        ]:
            with self.assertRaises(ValueError):
                bootstrap.profile(arguments)
            with self.assertRaises((ValueError, RuntimeError)):
                prepare.profile(arguments)
            with self.assertRaises(ValueError):
                relay.runtime_token(arguments)

    def test_hcs_selects_only_the_configured_controller_data_lun_independent_of_sd_name(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = Sysfs(Path(directory))
            tree.disk("sda", lun=0, kind="5")  # Read-only live ISO, not data.
            expected = tree.disk("sdaz")
            foreign = tree.root / "devices/platform/VMBUS:00/foreign"
            tree.disk("sdc", controller=foreign)
            selected, size = prepare.select_disk("hcs-hyperv", IDENTITY, tree.root)
            self.assertEqual(selected.resolve(), expected.resolve())
            self.assertEqual(size, 8 * 1024**3)
            # A regular file or char node is never allowed to become an mkfs target.
            fake = tree.root / "sdaz"
            fake.write_text("foreign bytes")
            with self.assertRaisesRegex(RuntimeError, "runtime_block_device_required"):
                prepare.device_metadata(fake, selected)

    def test_the_clients_disk_at_lun_2_never_becomes_the_data_disk(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = Sysfs(Path(directory))
            clients = tree.disk("sda", lun=2)  # Read-only Claude Code copy.
            (clients / "ro").write_text("1\n")
            with self.assertRaisesRegex(RuntimeError, "runtime_scsi_disk_required"):
                prepare.select_disk("hcs-hyperv", IDENTITY, tree.root, allow_readonly=True)
            expected = tree.disk("sdb")
            selected, _ = prepare.select_disk("hcs-hyperv", IDENTITY, tree.root)
            self.assertEqual(selected.resolve(), expected.resolve())

    def test_no_or_multiple_configured_data_luns_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = Sysfs(Path(directory))
            tree.disk("sda", lun=0)
            with self.assertRaisesRegex(RuntimeError, "runtime_scsi_disk_required"):
                prepare.select_disk("hcs-hyperv", IDENTITY, tree.root)
            tree.disk("sdb")
            tree.disk("sdc", host=8)
            with self.assertRaisesRegex(RuntimeError, "runtime_scsi_disk_required"):
                prepare.select_disk("hcs-hyperv", IDENTITY, tree.root)

    def test_wrong_controller_identity_class_or_driver_cannot_select_a_disk(self):
        for field in ["device_id", "class_id", "driver"]:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                tree = Sysfs(Path(directory))
                tree.disk()
                path = tree.controller / field
                if field == "driver":
                    path.unlink()
                    foreign = tree.root / "bus/vmbus/drivers/other"
                    foreign.mkdir()
                    path.symlink_to(foreign, target_is_directory=True)
                else:
                    path.write_text("{00000000-0000-0000-0000-000000000001}\n")
                with self.assertRaisesRegex(RuntimeError, "runtime_scsi_controller_required"):
                    prepare.select_disk("hcs-hyperv", IDENTITY, tree.root)

    def test_readonly_partition_holder_and_invalid_size_fail_before_device_access(self):
        for invalid in ["readonly", "partition", "child-partition", "holder", "small", "large"]:
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as directory:
                tree = Sysfs(Path(directory))
                block = tree.disk()
                if invalid == "readonly":
                    (block / "ro").write_text("1\n")
                elif invalid == "partition":
                    (block / "partition").write_text("1\n")
                elif invalid == "child-partition":
                    (block / "sdb1").mkdir()
                    (block / "sdb1/partition").write_text("1\n")
                elif invalid == "holder":
                    (block / "holders/dm-0").write_text("")
                else:
                    (block / "size").write_text(str((1 if invalid == "small" else 2048) * 1024**3 // 512))
                with self.assertRaises(RuntimeError):
                    prepare.select_disk("hcs-hyperv", IDENTITY, tree.root)
                if invalid == "readonly":
                    selected, _ = prepare.select_disk("hcs-hyperv", IDENTITY, tree.root, allow_readonly=True)
                    self.assertEqual(selected.resolve(), block.resolve())
                else:
                    with self.assertRaises(RuntimeError):
                        prepare.select_disk("hcs-hyperv", IDENTITY, tree.root, allow_readonly=True)

    def test_existing_virtio_profiles_keep_vdb_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = Sysfs(Path(directory))
            block = tree.root / "devices/pci/virtio2/block/vdb"
            block.mkdir(parents=True)
            (block / "device").symlink_to(block.parent.parent, target_is_directory=True)
            (block / "ro").write_text("0\n")
            (block / "size").write_text(str(8 * 1024**3 // 512))
            (block / "holders").mkdir()
            (tree.blocks / "vdb").symlink_to(block, target_is_directory=True)
            for backend in ["apple-vz", "qemu-kvm"]:
                selected, size = prepare.select_disk(backend, IDENTITY, tree.root)
                self.assertEqual(selected.name, "vdb")
                self.assertEqual(size, 8 * 1024**3)


class RelayStop(unittest.TestCase):
    def test_stop_signal_lets_a_reply_in_flight_finish(self):
        """systemd stops the relay as the guest powers off after answering a
        shutdown request; that answer must still reach the host."""
        import threading
        import time
        import types
        served = threading.Event()
        accepted = threading.Event()

        class Client:
            def close(self):
                pass

        class Listener:
            calls = 0

            def __enter__(self):
                return self

            def __exit__(self, *error):
                return False

            def bind(self, address):
                pass

            def listen(self, backlog):
                pass

            def accept(self):
                Listener.calls += 1
                if Listener.calls == 1:
                    return Client(), (2, 1)
                accepted.wait(1)
                relay.stopping(None, None)

        def serve(remote, token):
            accepted.set()
            time.sleep(0.3)
            served.set()

        saved = (relay.socket, relay.serve_client, relay.runtime_token, relay.signal.getsignal(relay.signal.SIGTERM))
        relay.socket = types.SimpleNamespace(
            socket=lambda *arguments: Listener(), AF_VSOCK=40, SOCK_STREAM=1, VMADDR_CID_ANY=-1, VMADDR_CID_HOST=2)
        relay.serve_client = serve
        relay.runtime_token = lambda: b"t" * 32
        try:
            relay.main()
        finally:
            relay.socket, relay.serve_client, relay.runtime_token = saved[:3]
            relay.signal.signal(relay.signal.SIGTERM, saved[3])
        self.assertTrue(served.is_set())


class NativeDiskAuthority(unittest.TestCase):
    CAPACITY = 8 * 1024**3

    def record(self):
        return {"kind": "new-disk", "runtime_id": IDENTITY.hex, "bytes": self.CAPACITY}

    def fixture(self, root):
        disk = root / "virtual-blocks"
        # The device-selection tests above own block-device/size validation.
        # This real FD tests the byte-level initializer without mounting a disk.
        disk.write_bytes(bytes(4096) + b"UNTOUCHED_AFTER_FIRST_BLOCK\0\xff" * 32)
        authority = root / "new-disk"
        authority.write_text(json.dumps(self.record()))
        authority.chmod(0o600)
        return disk, authority

    def test_authenticated_new_disk_record_is_specific_to_backend_runtime_and_capacity(self):
        encoded = json.dumps(self.record()).encode()
        self.assertEqual(bootstrap.data_authority(encoded, "hcs-hyperv", IDENTITY.hex), self.record())
        self.assertIsNone(bootstrap.data_authority(b'{"kind":"existing"}', "qemu-kvm", IDENTITY.hex))
        for backend in ["qemu-kvm", "apple-vz", "foreign"]:
            with self.subTest(backend=backend), self.assertRaises(ValueError):
                bootstrap.data_authority(encoded, backend, IDENTITY.hex)
        with self.assertRaises(ValueError):
            bootstrap.data_authority(encoded, "hcs-hyperv", "a" * 32)
        invalid = [
            {**self.record(), "bytes": True},
            {**self.record(), "bytes": float(self.CAPACITY)},
            {**self.record(), "bytes": 4 * 1024**3 - 1},
            {**self.record(), "bytes": 1024**4 + 1},
            {**self.record(), "bytes": self.CAPACITY + 512},
            {**self.record(), "runtime_id": "0" * 32},
            {**self.record(), "runtime_id": IDENTITY.hex.upper()},
            {**self.record(), "path": "/dev/sda"},
            {"kind": "existing", "bytes": self.CAPACITY},
            [],
        ]
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValueError):
                bootstrap.data_authority(json.dumps(record).encode(), "hcs-hyperv", IDENTITY.hex)
        with self.assertRaises(ValueError):
            bootstrap.data_authority(b'{"kind":"existing","kind":"existing"}', "hcs-hyperv", IDENTITY.hex)

    def test_first_block_marker_is_durable_and_authority_is_consumed_only_once(self):
        with tempfile.TemporaryDirectory() as directory:
            disk, authority = self.fixture(Path(directory))
            before = disk.read_bytes()
            with disk.open("r+b", buffering=0) as opened:
                prepare.initialize_blank_disk(opened.fileno(), "hcs-hyperv", IDENTITY, self.CAPACITY, authority)
                after = os.pread(opened.fileno(), len(before), 0)
                expected = f"OBLIVION-RUNTIME-1\n{IDENTITY.hex}\n".encode()
                self.assertEqual(after[:4096], expected + bytes(4096 - len(expected)))
                self.assertEqual(after[4096:], before[4096:])
                self.assertFalse(authority.exists())
                with self.assertRaises(RuntimeError):
                    prepare.initialize_blank_disk(opened.fileno(), "hcs-hyperv", IDENTITY, self.CAPACITY, authority)
                self.assertEqual(os.pread(opened.fileno(), len(after), 0), after)

    def test_invalid_or_missing_authority_never_changes_disk_or_consumes_the_record(self):
        for invalid in ["missing", "foreign-bytes", "wrong-id", "wrong-size", "wrong-backend", "symlink", "mode", "directory", "hardlink"]:
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                disk, authority = self.fixture(root)
                backend = "hcs-hyperv"
                if invalid == "missing":
                    authority.unlink()
                elif invalid == "foreign-bytes":
                    with disk.open("r+b", buffering=0) as opened:
                        opened.write(b"UNRELATED_DISK")
                elif invalid == "wrong-id":
                    authority.write_text(json.dumps({**self.record(), "runtime_id": "a" * 32}))
                elif invalid == "wrong-size":
                    authority.write_text(json.dumps({**self.record(), "bytes": self.CAPACITY + 1024**2}))
                elif invalid == "wrong-backend":
                    backend = "qemu-kvm"
                elif invalid == "symlink":
                    target = root / "unrelated-authority"
                    authority.rename(target)
                    authority.symlink_to(target)
                elif invalid == "mode":
                    authority.chmod(0o644)
                elif invalid == "directory":
                    authority.unlink()
                    authority.mkdir(mode=0o600)
                elif invalid == "hardlink":
                    os.link(authority, root / "linked-authority")
                before = disk.read_bytes()
                record = authority.read_bytes() if authority.is_file() else None
                with disk.open("r+b", buffering=0) as opened:
                    with self.assertRaises((RuntimeError, OSError, ValueError)):
                        prepare.initialize_blank_disk(opened.fileno(), backend, IDENTITY, self.CAPACITY, authority)
                self.assertEqual(disk.read_bytes(), before)
                self.assertEqual(authority.read_bytes() if authority.is_file() else None, record)
                if invalid == "symlink":
                    self.assertTrue(authority.is_symlink())


if __name__ == "__main__":
    unittest.main()
