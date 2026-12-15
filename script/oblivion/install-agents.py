#!/usr/bin/env python3
"""Install original pinned Linux clients, their distribution policy and notices.

Clients with a permissive license are installed in the Safe image. A client whose
terms do not cover redistribution is never included: the image carries this
installer, and the Safe installs the pinned package the first time the user
starts that client. It reads the copy that the desktop installer downloaded from
the official registry, from a read-only disk, or downloads it itself.

Archive integrity identifies upstream bytes. It does not establish legal
acceptance. The separate distribution inventory records the applicable license
category and documented conditions without replacing native authentication.
"""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request


POLICIES = {
    "codex": ("permissive", "image", "Apache-2.0", "Apache-2.0", ("LICENSE", "NOTICE"),
              ("include-license-and-notices", "retain-copyright")),
    "opencode2": ("permissive", "image", "MIT", "MIT", ("LICENSE",),
                  ("include-license-and-notices", "retain-copyright")),
    "claude": ("commercial-native", "first-use", "LicenseRef-Anthropic-Claude-Code", "SEE LICENSE IN LICENSE.md", ("LICENSE.md",),
               ("commercial-terms-apply", "unmodified-native-client", "native-authentication-methods-preserved",
                "end-user-owned-provider-credentials", "direct-provider-billing", "no-usage-resale-or-intermediation",
                "no-implied-endorsement")),
}
DOCUMENTATION = Path("usr/share/doc/oblivion-agents")
EVIDENCE = Path("usr/lib/oblivion/build-evidence.json")
INSTALLER = Path("usr/lib/oblivion/client-installer")
# The desktop installer downloads first-use clients from their official registry
# and gives each Safe the copy on a read-only disk with this serial. The header
# names the archive; its SHA-512 is checked against this image's lock.
CACHE_SERIAL = "oblivion-clients"
CACHE_MAGIC = b"OBLIVION-CLIENT-CACHE-1\n"
CACHE_HEADER = 4096
ARCHIVE_LIMIT = 512 * 1024 * 1024


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def distribution(agent, metadata):
    policy = metadata["distribution"]
    category, delivery, license, package_license, required, conditions = POLICIES[agent]
    if (policy["category"], policy["delivery"], policy["license"], policy["package_license"], policy["conditions"]) != (
            category, delivery, license, package_license, list(conditions)):
        raise ValueError("Official client distribution policy differs")
    if agent == "claude" and (policy.get("terms_url"), policy.get("integration_url")) != (
            "https://www.anthropic.com/legal/commercial-terms", "https://code.claude.com/docs/en/legal-and-compliance"):
        raise ValueError("Claude Code distribution terms are missing")
    names = []
    for notice in policy["notices"]:
        path = PurePosixPath(notice["path"])
        if (len(path.parts) != 2 or path.parts[0] != f'{agent}-{metadata["version"]}'
                or path.name in (".", "..", "distribution.json") or "\\" in notice["path"]
                or re.fullmatch(r"[0-9a-f]{64}", notice["sha256"]) is None
                or not notice["source"].startswith("https://raw.githubusercontent.com/")):
            raise ValueError("Invalid official client notice provenance")
        names.append(path.name)
    if len(names) != len(set(names)) or not set(required).issubset(names):
        raise ValueError("Required official client notices are missing")
    return policy


def notice_inputs(lock_path, agent, metadata):
    policy = distribution(agent, metadata)
    result = {}
    for notice in policy["notices"]:
        path = lock_path.parent / "agent-notices" / notice["path"]
        if (path.parent.is_symlink() or path.is_symlink() or not path.is_file()
                or not 0 < path.stat().st_size <= 1024 * 1024 or sha256(path) != notice["sha256"]):
            raise ValueError("Official client notice differs from its pinned source")
        result[path.name] = path.read_bytes()
    return result


def package_identity(package, metadata, source):
    value = json.loads((package / "package.json").read_text())
    if (value["name"], value["version"], value.get("license")) != (
            source["package"], source["version"], metadata["distribution"]["package_license"]):
        raise ValueError("Official client package identity or license differs from the lock")
    executable = package / source["executable"]
    if not executable.is_file() or not executable.resolve().is_relative_to(package.resolve()):
        raise ValueError("Official client executable is missing from the upstream package")
    return executable


def installed_client(root, agent, metadata, source):
    policy = distribution(agent, metadata)
    package = root / "usr/lib/oblivion/agents" / agent
    executable = package_identity(package, metadata, source)
    native = root / "usr/lib/oblivion/agents/bin" / agent
    entrypoint = root / "usr/bin" / agent
    if (not native.is_symlink() or native.readlink() != Path("..") / agent / source["executable"]
            or not entrypoint.is_symlink() or entrypoint.readlink() != Path("../lib/oblivion/guest/agent-wrapper.sh")):
        raise ValueError("Installed official client entrypoint differs")
    documentation = root / DOCUMENTATION / agent
    notices = []
    for notice in policy["notices"]:
        path = documentation / PurePosixPath(notice["path"]).name
        if path.is_symlink() or not path.is_file() or sha256(path) != notice["sha256"]:
            raise ValueError("Installed official client notice is missing or changed")
        notices.append({"path": path.relative_to(root).as_posix(), "sha256": notice["sha256"], "source": notice["source"]})
    policy_path = documentation / "distribution.json"
    if policy_path.is_symlink() or policy_path.read_bytes() != encoded(policy):
        raise ValueError("Installed official client distribution policy differs")
    # Preserve and identify upstream notices even when a platform package omits
    # its own top-level license. Supplemental pinned notices are always required.
    upstream = [{"path": path.relative_to(root).as_posix(), "sha256": sha256(path)}
                for path in sorted(package.rglob("*"))
                if path.is_file() and any(part.lower().startswith(("license", "licence", "notice", "copying", "copyright"))
                                          for part in path.relative_to(package).parts)]
    return {
        "id": agent, "version": metadata["version"],
        "package": {key: source[key] for key in ("package", "version", "url", "integrity")},
        "executable": {"path": executable.relative_to(root).as_posix(), "sha256": sha256(executable)},
        "distribution": {key: value for key, value in policy.items() if key != "notices"},
        "policy": {"path": policy_path.relative_to(root).as_posix(), "sha256": sha256(policy_path)},
        "notices": notices, "upstream_notices": upstream,
    }


def require_clients(root, agents, first_use=()):
    expected = set(agents)
    packages = root / "usr/lib/oblivion/agents"
    native = packages / "bin"
    if (({path.name for path in packages.iterdir() if path.name != "bin"} if packages.exists() else set()) != expected
            or ({path.name for path in native.iterdir()} if native.exists() else set()) != expected):
        raise ValueError("Unlisted or incomplete official client installation")
    for agent in POLICIES:
        for path, names in ((root / "usr/bin" / agent, expected | set(first_use)), (root / DOCUMENTATION / agent, expected)):
            if (path.exists() or path.is_symlink()) != (agent in names):
                raise ValueError("Unlisted or incomplete official client installation")


def staged_client(root, agent, metadata, source):
    """Describe a client that this image offers without containing it."""
    entrypoint = root / "usr/bin" / agent
    if not entrypoint.is_symlink() or entrypoint.readlink() != Path("../lib/oblivion/guest/agent-wrapper.sh"):
        raise ValueError("First-use client entrypoint differs")
    notice_inputs(root / INSTALLER / "install-agents.json", agent, metadata)
    return {"id": agent, "version": metadata["version"],
            "package": {key: source[key] for key in ("package", "version", "url", "integrity")},
            "distribution": {key: value for key, value in metadata["distribution"].items() if key != "notices"}}


def verify_installed(root):
    evidence = json.loads((root / EVIDENCE).read_text())
    lock_path = root / DOCUMENTATION / "install-agents.json"
    lock = json.loads(lock_path.read_text())
    architecture = evidence["architecture"]
    clients = evidence["clients"]
    if (evidence["format"] != "oblivion-official-clients" or evidence["version"] != 1 or lock["version"] != 1
            or architecture not in ("arm64", "amd64") or evidence["lock_sha256"] != sha256(lock_path)
            or not clients or len({client["id"] for client in clients}) != len(clients)):
        raise ValueError("Invalid installed official client evidence")
    first_use = evidence["first_use"]
    require_clients(root, [client["id"] for client in clients], [client["id"] for client in first_use])
    if first_use and sha256(root / INSTALLER / "install-agents.json") != evidence["lock_sha256"]:
        raise ValueError("First-use installer lock differs from the image lock")
    for client in first_use:
        metadata = lock["agents"][client["id"]]
        if client != staged_client(root, client["id"], metadata, metadata["architectures"][architecture]):
            raise ValueError("First-use client evidence differs from the filesystem")
    for client in clients:
        metadata = lock["agents"][client["id"]]
        if client != installed_client(root, client["id"], metadata, metadata["architectures"][architecture]):
            raise ValueError("Installed official client evidence differs from the filesystem")
    return evidence


def cache_identity(agent, architecture, metadata):
    source = metadata["architectures"][architecture]
    return {"agent": agent, "architecture": architecture, "integrity": source["integrity"],
            "package": source["package"], "version": source["version"]}


def local_cache(sysfs=Path("/sys")):
    """Return the read-only disk that holds the desktop's copy of first-use clients."""
    found = []
    blocks = sysfs / "class/block"
    for entry in sorted(blocks.iterdir()) if blocks.is_dir() else ():
        try:
            serial = (entry / "serial").read_text().strip()
        except OSError:
            continue
        if serial != CACHE_SERIAL:
            continue
        if (re.fullmatch(r"vd[a-z]+", entry.name) is None or (entry / "partition").exists()
                or (entry / "ro").read_text().strip() != "1"):
            raise ValueError("The local client disk is not a whole read-only disk")
        found.append(Path("/dev") / entry.name)
    if len(found) > 1:
        raise ValueError("More than one local client disk")
    return found[0] if found else None


def cached_size(cache, agent, architecture, metadata):
    """Return the archive size when the local disk holds this exact client, else None."""
    with open(cache, "rb") as source:
        header = source.read(CACHE_HEADER)
    if len(header) != CACHE_HEADER or not header.startswith(CACHE_MAGIC):
        return None
    line, newline, padding = header[len(CACHE_MAGIC):].partition(b"\n")
    if not newline or padding.strip(b"\0"):
        return None
    try:
        value = json.loads(line)
    except ValueError:
        return None
    if type(value) is not dict:
        return None
    size = value.pop("size", None)
    if type(size) is not int or not 0 < size <= ARCHIVE_LIMIT or value != cache_identity(agent, architecture, metadata):
        return None
    return size


def download(source, output, opener):
    digest = hashlib.sha512()
    size = 0
    with opener(source["url"], timeout=60) as response:
        if urllib.parse.urlsplit(response.url).scheme != "https" or urllib.parse.urlsplit(response.url).netloc != "registry.npmjs.org":
            raise ValueError("Agent download left the official npm registry")
        while chunk := response.read(65536):
            size += len(chunk)
            if size > ARCHIVE_LIMIT:
                raise ValueError("Agent archive exceeds the download limit")
            digest.update(chunk)
            output.write(chunk)
            if sys.stderr.isatty():
                print(f"\rDownloaded {size // 1_000_000} MB", end="", file=sys.stderr, flush=True)
    if sys.stderr.isatty():
        print(file=sys.stderr)
    return digest


def copy_cached(cache, size, output):
    digest = hashlib.sha512()
    with open(cache, "rb") as source:
        source.seek(CACHE_HEADER)
        remaining = size
        while remaining:
            chunk = source.read(min(65536, remaining))
            if not chunk:
                raise ValueError("The local copy of the client is incomplete")
            remaining -= len(chunk)
            digest.update(chunk)
            output.write(chunk)
    return digest


def install(agent, architecture, metadata, notices, root, verify, *, opener=urllib.request.urlopen, cache=None):
    """Install a client from its registry, or from a local copy of cache=(disk, size)."""
    version = metadata["version"]
    source = metadata["architectures"][architecture]
    target = root / "usr/lib/oblivion/agents" / agent
    native = root / "usr/lib/oblivion/agents/bin" / agent
    documentation = root / DOCUMENTATION / agent
    if any(path.exists() or path.is_symlink() for path in (target, native, documentation)):
        raise ValueError(f"Refusing to replace an existing {agent} installation")
    target.parent.mkdir(parents=True, exist_ok=True)
    native.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f".{agent}-build-", dir=target.parent) as directory:
        work = Path(directory)
        with (work / "agent.tgz").open("wb") as output:
            digest = download(source, output, opener) if cache is None else copy_cached(*cache, output)
        integrity = "sha512-" + base64.b64encode(digest.digest()).decode("ascii")
        if integrity != source["integrity"]:
            raise ValueError(f"{agent} archive differs from install-agents.json")
        with tarfile.open(work / "agent.tgz", "r:gz") as archive:
            archive.extractall(work / "unpacked", filter="data")
        package = work / "unpacked/package"
        executable = package_identity(package, metadata, source)
        executable.chmod(0o755)
        if verify:
            output = subprocess.run([str(executable), "--version"], check=True, capture_output=True,
                                    text=True, timeout=30, env={"PATH": os.defpath, "HOME": directory})
            if version not in output.stdout:
                raise ValueError(f"{agent} version output differs from the lock")
        package.rename(target)
        try:
            documentation.mkdir(parents=True)
            for name, data in notices.items():
                (documentation / name).write_bytes(data)
            (documentation / "distribution.json").write_bytes(encoded(metadata["distribution"]))
            # Published last: an installation without this link never completed.
            native.symlink_to(Path("..") / agent / source["executable"])
        except OSError:
            native.unlink(missing_ok=True)
            shutil.rmtree(target)
            if documentation.exists():
                shutil.rmtree(documentation)
            raise
    print(f"Installed {agent} {version} ({architecture}), upstream SHA-512 and required notices verified")


def install_selected(lock_path, architecture, agents, root, verify, *, opener=urllib.request.urlopen):
    lock = json.loads(lock_path.read_text())
    if lock["version"] != 1 or architecture not in ("arm64", "amd64"):
        raise ValueError("Unsupported agent lock or architecture")
    selected = list(dict.fromkeys(agents))
    if not selected or not set(selected).issubset(POLICIES):
        raise ValueError("Choose pinned official clients")
    # Validate every selected policy and all required notice bytes before any
    # network access or installation. A SHA-512 pin alone is not a license gate.
    notices = {agent: notice_inputs(lock_path, agent, lock["agents"][agent]) for agent in selected}
    bundled = [agent for agent in selected if POLICIES[agent][1] == "image"]
    first_use = [agent for agent in selected if POLICIES[agent][1] == "first-use"]
    if not bundled:
        raise ValueError("A Safe image needs at least one bundled client")
    require_clients(root, [])
    if (root / INSTALLER).exists() or (root / EVIDENCE).exists() or (root / DOCUMENTATION / "install-agents.json").exists():
        raise ValueError("Refusing to replace official client build evidence")
    for agent in bundled:
        install(agent, architecture, lock["agents"][agent], notices[agent], root, verify, opener=opener)
    (root / "usr/bin").mkdir(parents=True, exist_ok=True)
    for agent in selected:
        (root / "usr/bin" / agent).symlink_to(Path("../lib/oblivion/guest/agent-wrapper.sh"))
    if first_use:
        (root / INSTALLER).mkdir(parents=True)
        shutil.copyfile(__file__, root / INSTALLER / "install-agents.py")
        shutil.copyfile(lock_path, root / INSTALLER / "install-agents.json")
        for agent in first_use:
            for notice in lock["agents"][agent]["distribution"]["notices"]:
                path = root / INSTALLER / "agent-notices" / notice["path"]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(notices[agent][path.name])
    (root / DOCUMENTATION / "install-agents.json").write_bytes(lock_path.read_bytes())
    evidence = {"format": "oblivion-official-clients", "version": 1, "architecture": architecture,
                "lock_sha256": sha256(lock_path), "clients": [
                    installed_client(root, agent, lock["agents"][agent], lock["agents"][agent]["architectures"][architecture])
                    for agent in bundled], "first_use": [
                    staged_client(root, agent, lock["agents"][agent], lock["agents"][agent]["architectures"][architecture])
                    for agent in first_use]}
    with (root / EVIDENCE).open("xb") as output:
        output.write(encoded(evidence))
    return verify_installed(root)


def install_first_use(agent, architecture, root, *, opener=urllib.request.urlopen, cache=None):
    """Install one staged client in this Safe's encrypted system layer.

    cache is the read-only disk with the desktop's copy, if this Safe has one.
    A copy of another version is ignored and the registry is used instead.
    """
    lock_path = root / INSTALLER / "install-agents.json"
    metadata = json.loads(lock_path.read_text())["agents"][agent]
    if distribution(agent, metadata)["delivery"] != "first-use":
        raise ValueError(f"{agent} is part of the Safe image")
    notices = notice_inputs(lock_path, agent, metadata)
    packages = root / "usr/lib/oblivion/agents"
    # The caller's private umask must not leave a root-only client behind.
    os.umask(0o022)
    with (root / "run/oblivion-client-installer.lock").open("w") as guard:
        # Two terminals can start the same client for the first time together.
        fcntl.flock(guard, fcntl.LOCK_EX)
        if (packages / "bin" / agent).exists():
            return
        # A closed Safe can interrupt an installation before its final link.
        for stale in (*packages.glob(f".{agent}-build-*"), packages / agent, root / DOCUMENTATION / agent):
            if stale.exists():
                shutil.rmtree(stale)
        size = cached_size(cache, agent, architecture, metadata) if cache is not None else None
        origin = ("Installing the copy that Oblivion's installer downloaded from the official npm registry."
                  if size is not None else "Downloading it from the official npm registry through this Safe's network.")
        print(f"""{metadata["name"]} {metadata["version"]} is not included in Oblivion.
{origin}
Its own terms apply: {metadata["distribution"]["integration_url"]}""", file=sys.stderr, flush=True)
        install(agent, architecture, metadata, notices, root, True, opener=opener,
                cache=None if size is None else (cache, size))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    image = commands.add_parser("image", help="Prepare the clients of a Safe image")
    image.add_argument("architecture", choices=("arm64", "amd64"))
    image.add_argument("root", type=Path, help="Guest rootfs to receive clients and their required notices")
    image.add_argument("agents", nargs="+", choices=tuple(POLICIES))
    image.add_argument("--lock", type=Path, default=Path(__file__).with_suffix(".json"))
    image.add_argument("--verify", action="store_true", help="Run --version on the matching Linux architecture")
    first_use = commands.add_parser("first-use", help="Download a staged client inside a running Safe")
    first_use.add_argument("agent", choices=tuple(agent for agent in POLICIES if POLICIES[agent][1] == "first-use"))
    args = parser.parse_args()
    if args.command == "image":
        install_selected(args.lock, args.architecture, args.agents, args.root.resolve(), args.verify)
        return
    signal.alarm(1800)
    try:
        install_first_use(args.agent, {"aarch64": "arm64", "x86_64": "amd64"}[os.uname().machine], Path("/"),
                          cache=local_cache())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        reason = error.reason if isinstance(error, urllib.error.URLError) else error
        raise SystemExit(f"""The client was not installed: {reason}
Check this Safe's network policy (F9). Strict needs a rule for registry.npmjs.org.""") from None


if __name__ == "__main__":
    main()
