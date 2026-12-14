#!/usr/bin/env python3
"""Exercise desktop bootstrap delivery and verification without installing."""
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[2]
INSTALLER = REPO / "install.sh"
HOST = {"Darwin": "macos", "Linux": "linux"}.get(platform.system())
spec = importlib.util.spec_from_file_location("release_assets", Path(__file__).with_name("release-assets.py"))
release_assets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release_assets)


class Bootstrap(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="oblivion-install-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def shell(self, function, *args):
        return subprocess.run(
            ["/bin/bash", "-c", 'source "$1"; shift; "$@"', "fixture", str(INSTALLER), function, *map(str, args)],
            capture_output=True, text=True,
        )

    def setup_script(self, script, *args):
        return subprocess.run(
            ["/bin/sh", str(REPO / script), *map(str, args)], cwd=self.root,
            capture_output=True, text=True, env={**os.environ, "TMPDIR": str(self.root)},
        )

    def sidecar(self, asset):
        asset.with_name(asset.name + ".sha256").write_text(
            f"{hashlib.sha256(asset.read_bytes()).hexdigest()}  {asset.name}\n"
        )

    def archive(self, name, kind=tarfile.REGTYPE, target=""):
        path = self.root / "fixture.tar"
        with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as archive:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            entry.linkname = target
            data = b"synthetic bundle file\n" if kind == tarfile.REGTYPE else b""
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        return path

    def test_help_works_from_file_and_pipe_without_network(self):
        result = subprocess.run(["/bin/bash", str(INSTALLER), "--help"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run(["/bin/bash", "-s", "--", "--help"], input=INSTALLER.read_text(), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--version", result.stdout)
        for script in ("setup_mac_os.sh", "setup_linux.sh"):
            result = self.setup_script(script, "--help")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--asset", result.stdout)
            self.assertIn("--check", result.stdout)
            result = self.setup_script(script, "--version", "v1.0.0", "--asset", "example")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("either --version TAG or --asset FILE", result.stderr)

    def test_only_current_stable_or_explicit_rc_tags_map_to_product_versions(self):
        for tag, expected in (("v1.0.0", "1.0.0"), ("v1.12.3", "1.12.3"), ("v1.0.0-rc.2", "1.0.0~rc2")):
            result = self.shell("release_version", tag)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, expected)
        for tag in ("v0.1.0-beta.3", "v2.0.0", "dev", "v1.0.0-rc.0", "v1.0.0-rc.02", "v1.00.0", "v1.0.0/path", "v1.0.0\n"):
            with self.subTest(tag=tag):
                self.assertNotEqual(self.shell("release_version", tag).returncode, 0)

    def test_macs_without_nested_virtualization_stop_before_the_download(self):
        for chip in ("Apple M1", "Apple M1 Pro", "Apple M2 Ultra", "Apple M1 (Virtual)"):
            with self.subTest(chip=chip):
                result = self.shell("supported_mac", chip)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("M3 chip or newer", result.stderr)
        for chip in ("Apple M3", "Apple M4 Pro", "Apple M5 Max", "Apple M10", "Apple M20 Pro"):
            with self.subTest(chip=chip):
                self.assertEqual(self.shell("supported_mac", chip).returncode, 0)

    def test_release_packer_checksums_are_accepted_with_exact_names(self):
        source = self.root / "oblivion-1.0.0~rc2-darwin-arm64.tar"
        source.write_bytes(bytes(range(256)) * 9)
        staged = self.root / "staged"
        release_assets.stage(source, staged, part_bytes=1024)
        delivery = source.name.replace("~", "-")
        checksum = (staged / (delivery + ".sha256")).read_text().rstrip("\n")
        result = self.shell("checksum_digest", checksum, delivery)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, hashlib.sha256(source.read_bytes()).hexdigest())
        self.assertEqual(self.shell("verify_digest", source, result.stdout, HOST).returncode, 0)
        for index, line in enumerate((staged / (delivery + ".parts.sha256")).read_text().splitlines(), 1):
            name = delivery + f".part{index:02d}"
            result = self.shell("checksum_digest", line, name)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.shell("verify_digest", staged / name, result.stdout, HOST).returncode, 0)
            self.assertNotEqual(self.shell("checksum_digest", line, delivery + ".part99").returncode, 0)
        source.write_bytes(b"changed fixture")
        self.assertNotEqual(self.shell("verify_digest", source, checksum[:64], HOST).returncode, 0)

    def test_release_asset_fetches_whole_or_reassembles_verified_parts(self):
        source = self.root / ("oblivion-1.0.0~rc2-darwin-arm64.tar" if HOST == "macos"
                              else "oblivion-desktop_1.0.0~rc2_amd64.deb")
        source.write_bytes(bytes(range(256)) * 9)
        name = source.name.replace("~", "-")
        script = """
            source "$1"
            fetch() {
              if [[ -f $fixture/${1##*/} ]]; then
                /bin/cp "$fixture/${1##*/}" "$2" && printf 200
              else
                printf 404
              fi
            }
            fixture=$2
            release_asset v1.0.0-rc.2 "$3" "$4" "$5"
            verify_asset "$4" "$3" "$5"
        """
        for limit in (1024, 4096):
            staged = self.root / f"staged-{limit}"
            work = self.root / f"work-{limit}"
            work.mkdir()
            release_assets.stage(source, staged, part_bytes=limit)
            command = ["/bin/bash", "-c", script, "fixture", str(INSTALLER),
                       str(staged), name, str(work), HOST]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((work / name).read_bytes(), source.read_bytes())
            if limit == 1024:
                (staged / (name + ".part02")).write_bytes(b"corrupt")
                result = subprocess.run(command, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("SHA-256 mismatch", result.stderr)

    @unittest.skipUnless(HOST == "linux" and Path("/usr/bin/dpkg-deb").is_file(), "needs Debian tools")
    def test_linux_setup_checks_real_deb_metadata_before_installing(self):
        arch = subprocess.check_output(["/usr/bin/dpkg", "--print-architecture"], text=True).strip()
        package = self.root / "package" / "DEBIAN"
        package.mkdir(parents=True)
        control = package / "control"
        asset = self.root / f"oblivion-desktop_1.0.0-dev2.abcdef012345_{arch}.deb"
        fields = {"Package": "oblivion-desktop", "Architecture": arch, "Version": "1.0.0~dev2.abcdef012345"}

        def build(**overrides):
            control.write_text("Maintainer: Test <test@example.invalid>\nDescription: Test fixture\n" +
                               "".join(f"{key}: {value}\n" for key, value in (fields | overrides).items()))
            subprocess.run(["/usr/bin/dpkg-deb", "--build", "--root-owner-group", package.parent, asset],
                           capture_output=True, check=True)
            self.sidecar(asset)

        build()
        result = self.setup_script("setup_linux.sh", "--asset", asset.name, "--check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No installation performed", result.stdout)
        self.assertFalse(list(self.root.glob("oblivion-install.*")))
        for field, invalid in (("Package", "unrelated"), ("Architecture", "all"), ("Version", "1.1.0")):
            with self.subTest(field=field):
                build(**{field: invalid})
                result = self.setup_script("setup_linux.sh", "--asset", asset, "--check")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Unexpected desktop package", result.stderr)
        asset.write_bytes(b"corrupt")
        result = self.setup_script("setup_linux.sh", "--asset", asset, "--check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA-256 mismatch", result.stderr)

    def test_mac_setup_checks_tar_without_running_native_installer(self):
        root = "oblivion-1.0.0~rc2-darwin-arm64"
        asset = self.root / "oblivion-1.0.0-rc2-darwin-arm64.tar"
        with tarfile.open(asset, "w", format=tarfile.USTAR_FORMAT) as tar:
            for file in ("install.sh", "bin/oblivion"):
                item = tarfile.TarInfo(f"{root}/{file}")
                data = b"#!/bin/sh\nexit 42\n"
                item.mode = 0o755
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
        self.sidecar(asset)
        if HOST == "macos" and platform.machine() == "arm64":
            result = self.setup_script("setup_mac_os.sh", "--asset", asset, "--check")
        else:
            result = self.shell("install_macos", self.root, asset.name, "1.0.0~rc2", "yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No installation performed", result.stdout)
        self.assertFalse(list(self.root.glob("oblivion-install.*")))

    def test_checksum_records_reject_extra_names_or_commands(self):
        digest = "a" * 64
        name = "oblivion-1.0.0-darwin-arm64.tar"
        for line in (digest + "  ../outside", digest + "  " + name + " extra", digest + " *" + name,
                     digest + "  " + name + "\n" + digest + "  second", "$(touch outside)  " + name):
            with self.subTest(line=line):
                self.assertNotEqual(self.shell("checksum_digest", line, name).returncode, 0)
        self.assertFalse((self.root / "outside").exists())

    def test_asset_checksum_rejects_an_unterminated_second_record(self):
        asset = self.root / "oblivion-1.0.0-darwin-arm64.tar"
        asset.write_bytes(b"synthetic content")
        self.sidecar(asset)
        checksum = (self.root / (asset.name + ".sha256")).read_bytes()
        (self.root / "checksum").write_bytes(checksum + b"extra")
        result = self.shell("verify_asset", self.root, asset.name, HOST)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exactly one checksum record", result.stderr)

    def test_archive_accepts_regular_files_with_expected_root(self):
        root = "oblivion-1.0.0~rc2-darwin-arm64"
        path = self.archive(root + "/lib/manager/@opentui/file with spaces")
        result = self.shell("validate_archive", path, root, self.root)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_archive_rejects_traversal_links_special_files_and_other_roots(self):
        root = "oblivion-1.0.0~rc2-darwin-arm64"
        for name, kind, target in (
            ("outside/file", tarfile.REGTYPE, ""),
            ("/absolute/file", tarfile.REGTYPE, ""),
            (root + "/../outside", tarfile.REGTYPE, ""),
            (root + "/./file", tarfile.REGTYPE, ""),
            (root + "/link", tarfile.SYMTYPE, "../../outside"),
            (root + "/link", tarfile.LNKTYPE, "outside"),
            (root + "/fifo", tarfile.FIFOTYPE, ""),
        ):
            with self.subTest(name=name, kind=kind):
                path = self.archive(name, kind, target)
                result = self.shell("validate_archive", path, root, self.root)
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
