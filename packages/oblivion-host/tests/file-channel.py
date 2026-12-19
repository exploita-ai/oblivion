#!/usr/bin/env python3
"""Exercise fixed-root native Files dispatch without a VM or production data."""
import importlib.util
import json
from pathlib import Path
import socket
import struct
import unittest

spec = importlib.util.spec_from_file_location("file_channel", Path(__file__).resolve().parents[1] / "guest/file-channel.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class NativeFiles(unittest.TestCase):
    def request(self, value):
        sender, receiver = socket.socketpair()
        self.addCleanup(sender.close)
        self.addCleanup(receiver.close)
        data = json.dumps(value).encode()
        sender.sendall(struct.pack(">I", len(data)) + data)
        return module.command(receiver.fileno())

    def test_import_and_recovery_pass_only_bounded_metadata_to_fixed_guest_roots(self):
        for operation in ("import", "status", "recover", "discard"):
            request = {"operation": operation, "id": "a" * 32, "safe_id": "b" * 32, "opening": "c" * 32}
            if operation == "import":
                request["name"] = "project città"
                request["replace"] = False
            command, metadata = self.request(request)
            self.assertEqual(command, ["/usr/bin/oblivion-copy", "native-files", "/vault/home/.oblivion-file-staging", "/vault/workspace", "3600000"])
            self.assertEqual(json.loads(metadata), request)
            self.assertNotIn(request["id"], command)

    def test_transfers_inventory_uses_only_the_fixed_import_receiver(self):
        request = {"operation": "transfers", "safe_id": "b" * 32, "opening": "c" * 32, "after": None, "limit": 8}
        for after in (None, "d" * 32):
            request["after"] = after
            command, metadata = self.request(request)
            self.assertEqual(command, ["/usr/bin/oblivion-copy", "native-files", "/vault/home/.oblivion-file-staging", "/vault/workspace", "3600000"])
            self.assertEqual(json.loads(metadata), request)
        for invalid in ({**request, "direction": "export"}, {**request, "root": "/etc"}, {**request, "id": "a" * 32}, {**request, "safe_id": "../safe"},
                        {**request, "opening": False}, {**request, "after": "../outside"}, {**request, "after": False}, {**request, "limit": True},
                        {**request, "limit": 0}, {**request, "limit": 9}, {**request, "limit": 1.5}, {**request, "limit": "8"},
                        {key: value for key, value in request.items() if key != "after"}):
            with self.assertRaises(ValueError):
                self.request(invalid)

    def test_unknown_fields_bad_ids_and_path_expansion_never_select_another_root(self):
        request = {"operation": "status", "id": "a" * 32, "safe_id": "b" * 32, "opening": "c" * 32}
        for invalid in ({**request, "root": "/etc"}, {**request, "id": "../outside"}, {**request, "opening": None}, {**request, "operation": "remove"},
                        {**request, "operation": "import", "name": "../outside"}, {**request, "operation": "import", "name": ""}):
            with self.assertRaises(ValueError):
                self.request(invalid)
        request = {"operation": "import", "id": "a" * 32, "safe_id": "b" * 32, "opening": "c" * 32, "name": "note", "replace": True}
        command, metadata = self.request(request)
        self.assertEqual(json.loads(metadata), request)
        for replace in ("yes", 1, None):
            with self.assertRaises(ValueError):
                self.request({**request, "replace": replace})
        with self.assertRaises(ValueError):
            self.request({key: value for key, value in request.items() if key != "replace"})

    def test_export_retains_only_explicit_guest_roots(self):
        command, metadata = self.request({"operation": "export"})
        self.assertEqual(command, ["/usr/bin/oblivion-copy", "documents", "/vault", "3600000"])
        self.assertIsNone(metadata)
        for root in ("workspace", "imports", "home", "/etc"):
            with self.assertRaises(ValueError):
                self.request({"operation": "export", "root": root})


if __name__ == "__main__":
    unittest.main()
