<p align="center">
  <img src="assets/oblivion-logo.svg" width="900" alt="Oblivion">
</p>

<h1 align="center">A privacy layer for your coding agents</h1>

<p align="center">
  Keep your agent. Keep your terminal.<br>
  Run Codex, Claude Code and OpenCode 2 inside isolated, encrypted <strong>Safes</strong>.
</p>

<p align="center">
  <a href="https://github.com/exploita-ai/oblivion/actions/workflows/oblivion-check.yml"><img alt="Source checks" src="https://github.com/exploita-ai/oblivion/actions/workflows/oblivion-check.yml/badge.svg?branch=dev"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/Oblivion-MIT-d32f2f.svg"></a>
  <a href="docs/PREVIEW.md"><img alt="Status: 1.0" src="https://img.shields.io/badge/status-1.0-d32f2f.svg"></a>
  <a href="https://github.com/exploita-ai/oblivion/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/exploita-ai/oblivion?color=d32f2f"></a>
</p>

```sh
# Create an encrypted Safe, connect it to Tor and start the official client
oblivion run --name research codex

# Open another agent on the same encrypted files
oblivion run --safe research claude

# Close everything, then keep a whole session in RAM and save nothing
oblivion lock
oblivion run --ephemeral codex

# Everything after the agent name reaches the client unchanged
oblivion run --safe research codex resume --last

# Or open the terminal manager
oblivion
```

Oblivion puts three protections around the agent:

- **LUKS2 encryption for what it saves.** Conversations, files, provider logins
  and installed software go into an encrypted volume, one for each Safe, with its
  own key. Closed, it cannot be read without your password.
- **Tor for what it sends.** Every program in a Safe goes out through Tor, name
  lookups included. If Tor is not ready or fails, the Safe stays offline and never
  falls back to a direct connection. You can use your own SOCKS5 proxy instead.
- **Ephemeral mode for what should not stay.** `oblivion run --ephemeral codex`
  keeps the whole session in RAM. Close it and the conversation, the files and the
  login are gone.

Each Safe runs in its own virtual machine, so the agent cannot read the files on
your computer or step around these protections. Files enter and leave only when
you copy them.

## Install Oblivion 1.0

Oblivion 1.0 runs on Apple Silicon Macs, Debian-based Linux desktops and
Windows 11 x64 Pro/Enterprise. Hardware virtualization is required everywhere;
there is no slower software fallback. You need about 10 GB of free disk space;
the download is about 1.8 GB. 16 GB of memory or more is recommended, and
24–32 GB hosts were used to test ten Safes open at the same time.

### macOS (Apple Silicon)

Requires a Mac with an M3 chip or newer and macOS 15 or newer (Oblivion runs
virtual machines inside a virtual machine, which earlier chips do not support).

```sh
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/exploita-ai/oblivion/v1.0.0/install.sh \
  | bash -s -- --version v1.0.0
```

The installer checks the SHA-256 of the download, does not ask for your
password and does not change macOS security settings. The command is installed
at `~/.local/bin/oblivion`. Then run:

```sh
oblivion run codex
```

### Linux desktop (Debian-based, amd64 or arm64)

Requires a Debian-based system with APT, KVM and `vhost_vsock`; the installer
uses `sudo` only for APT installation of the desktop package and its
dependencies.

```sh
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/exploita-ai/oblivion/v1.0.0/install.sh \
  | bash -s -- --linux --version v1.0.0
```

APT asks for administrator approval. Then run `oblivion` as your normal user.

### Windows 11 x64 (Pro or Enterprise)

Requires Windows 11 x64 Pro or Enterprise with Hyper-V virtualization available
and administrator approval for the one-time helper setup. Download
`oblivion-1.0.0-windows-x86_64.zip` and its `.sha256` file from the
[v1.0.0 release](https://github.com/exploita-ai/oblivion/releases/tag/v1.0.0),
verify the checksum, extract the ZIP, and run `install.cmd` from a normal
terminal in the extracted folder. Setup enables Hyper-V if needed and may ask
for a restart; run `install.cmd` again after restarting. Then run `oblivion` in
a normal terminal.

Windows Home, Windows ARM64 and running Oblivion as an administrator account
are outside the tested profile. See [Windows](docs/WINDOWS.md) for setup and
maintenance details.

The first launch creates your encrypted archive, asks you to choose its
password and opens Codex. Sign in with your own provider account inside the
Safe. To work without saving anything, use `oblivion run --ephemeral codex`.

To remove Oblivion and keep your encrypted Safes, run `oblivion runtime stop`
and then `oblivion runtime uninstall`. `oblivion runtime atomic` instead of
`uninstall` deletes the Safes too.

**Before you rely on it**, read [what has been tested and what has not](docs/PREVIEW.md).
Oblivion has not received an independent security audit. A lost password cannot
be recovered: keep your own copy of important work.

## What is a Safe?

A Safe is a separate Linux VM with its own encrypted disk, home, workspace,
agent profiles and network gateway. Several agent sessions can use the same
Safe and its files, and several Safes can be open at the same time within the
memory available on your computer. Different Safes have separate filesystems and credential
stores. Supported credential-only delegation to an agent-created child is an
explicit exception; it does not share a filesystem or copy a whole agent profile.
Closing a Safe stops its processes and locks its volume; it does not delete its
persistent conversations or files.

On desktop systems, a native headless launcher manages a Debian controller VM
and connects your existing terminal to the Safe. No UTM or VirtualBox window is
part of this flow. **Oblivion Live** uses the same headless controller VM, with
a reviewed data partition on its boot USB instead of a desktop disk image.
RAM-only Live runs do not attach that persistent partition. Debian owns hardware
drivers, Wi-Fi, keyboard and operating-system preferences; Oblivion owns Safes
and its application settings.

On Live, standard Debian consoles configure networking, keyboard and time zone.
See the [Live controls and storage guide](docs/LIVE.md).

```text
Your terminal / Debian Live terminal
     └─ Native launcher
          └─ Headless Debian controller VM
               ├─ Safe A: VM + encrypted disk + gateway
               └─ Safe B: VM + encrypted disk + gateway
```

## What you get

| Capability | Boundary |
| --- | --- |
| **Official clients** | Unmodified, pinned Codex, Claude Code and OpenCode 2 executables. Codex and OpenCode 2 are included. Claude Code is not: on macOS, Linux and Windows the installer downloads it from npm, and each Safe installs that copy the first time it uses Claude, also offline. Agent arguments stay separate; no shell command reconstruction. |
| **Encrypted storage** | A general LUKS2 archive for Oblivion's catalog and settings, with an independent LUKS2 volume for each persistent Safe. |
| **Ephemeral mode** | Application state and new Safes in RAM, without unlocking or borrowing credentials from the persistent archive. |
| **Per-Safe networking** | Tor or an explicitly configured SOCKS5 proxy; Open Internet, Strict and Offline policies. No direct fallback. |
| **Explicit file copies** | Local selection, guest browser, reviewed manifests and verified hashes through private streams. No shared host folders. |
| **Inactivity locking** | Human input renews the timer; generated output and background tasks do not. Locking stops active work. |
| **Agent tools** | [Scoped MCP operations](docs/PROVIDERS.md#oblivion-tools-for-agents) for Safe status, child-Safe creation, managed chat jobs and Tor rotation. |
| **Native conversations** | Each agent keeps its own chats and native resume inside the Safe. Cross-agent history conversion and synchronization are outside the 1.0 scope. |
| **Share** | Export one Safe, a family branch or all Safes to a separate passphrase-encrypted package. Import into new offline volumes after full verification. |
| **Personal backup** | [Copy the complete closed encrypted volume](docs/BACKUPS.md) through a revocable private stream. Restore the original identity using its original password; native credentials may be included. |
| **Passwords** | [Change the password of a Safe](docs/PASSWORDS.md) and of the Safes created from it, with explicit recovery after interruption. Backups you already exported keep their old password. |

Each client keeps its own conversations and its own resume command. Oblivion does
not convert or synchronize conversations between agents.

An agent can ask for a child Safe to work in. Child Safes are marked in the
manager, have their own disk and network, and stop when you lock the parent. A
child starts with its parent's network: the same Tor or proxy route and the same
policy. An agent never starts a child with more network than its parent has, so
an Offline parent gets an Offline child. See
[provider limits](docs/PROVIDERS.md) for how a child signs in.

## Networking

Tor is the default transport. You can select a SOCKS5 proxy when opening a Safe.
The Safe remembers that choice for the next time; open it with `--tor` to go back
to Tor:

```sh
oblivion run --safe research --tor codex
oblivion run --safe research -x socks5h://192.0.2.10:1080 claude
oblivion run --safe research --proxy-profile office opencode2

# Change the selected Safe from another terminal
oblivion network set --safe research --policy offline
oblivion network set --safe research --tor
oblivion network rule allow --safe research api.example.com
```

The address above is a documentation example. Named proxy profiles keep their
credentials inside encrypted application storage. Oblivion refuses a proxy URL
that contains a password, because other programs can read a command's arguments:
give `socks5h://USER@HOST:PORT` and type the password at the private prompt, or
pipe it with `--password-stdin`.

A SOCKS5 proxy sees every destination name the Safe asks for and resolves it
itself, so a name such as `127.0.0.1.nip.io` reaches services on the proxy's own
computer and network. SOCKS5 is not encrypted: its username, password and those
names cross the networks between your computer and the proxy in clear text.
Onion addresses work only with Tor. See
[A proxy on your own computer](docs/CLI.md#a-proxy-on-your-own-computer).

All processes in a Safe, including shells, package managers and programs run
with sudo, pass through its gateway. DNS for requested destinations is resolved
through the selected transport. UDP is blocked; Tor and this SOCKS5 integration
provide TCP connectivity. Open Internet permits public TCP destinations while
retaining explicit blocks and address restrictions. Strict permits only
destinations with an allow rule. Oblivion does not add your agent's provider for
you, so Strict blocks every destination until you allow one with
`oblivion network rule allow --safe SAFE HOST[:PORT]` or under **Network → Edit
rules** in the manager. Both list what the Safe recently blocked, kept only in
memory while it is open. Offline denies provider and tool traffic.
[Rules and proxies](docs/CLI.md#allow-and-block-rules)

Changing transport or rotating Tor interrupts the selected Safe's existing
connections. The application route stays blocked until verification succeeds;
an unconfirmed failure stays blocked. Other Safes have independent gateways. By default each online Safe gets its own
gateway VM; an explicit high-density controller configuration can host isolated
gateway cells for several Safes in shared gateway VMs without sharing Tor,
rules or proxy state.
Dedicated telemetry collectors known for the pinned clients are blocked, and
supported client telemetry settings are disabled. This cannot distinguish
telemetry from model traffic sharing the same encrypted destination.

The footer separates the host's `Network` link from verified `Tor` and `SOCKS5`
routes. A Safe's current `Strict`, `Open Internet` or `Offline` policy appears
beside Network only with a fresh observation for that exact host and Safe
opening. A lock, reopening or expired observation removes the old policy and
protected-route marks. The physical Network indicator remains available on the
welcome screen; it does not assert that a provider is reachable.

## Files and authentication

Sign in through each official client inside the Safe. Oblivion does not replace
provider login or read the profiles on your computer. Provider accounts, permissions
and billing remain yours, and each client's license and service terms apply.

Nothing on your computer is mounted in a Safe. Files enter and leave only when
you copy them:

```sh
oblivion safe open research
oblivion files import --safe research --source ./project --name project
oblivion files export --safe research --path workspace/project --destination ./exports
oblivion close research
```

Oblivion shows what will be copied, with file counts, total size and a digest,
and asks for confirmation. While an agent is running, **F7** opens Files and
**F9** opens Network; **Esc** returns to the agent. See
[copying files](docs/FILES.md) for selections, recovery and unattended copies.

Share differs from a personal backup: a full disk backup can contain saved
provider credentials. Share selects portable conversations and files, excluding
agent profiles, credential stores and the installed OS overlay. Possible secrets
inside selected document contents or messages require review; automatic scanning
is best effort.

```sh
oblivion unlock
oblivion share export --safe research research.oblivion-share
oblivion share export --branch research team.oblivion-share
oblivion share export --all collection.oblivion-share

# On the receiving installation
oblivion unlock
oblivion share import research.oblivion-share
```

The sender closes the selected Safes, reviews the content and chooses a separate
sharing passphrase. The receiver chooses a new password for the imported Safes.
Existing Safes remain intact; imported Safes get new identities and keys and
start offline. Importing application lock settings requires `--apply-settings`.
See [Share and recovery](docs/SHARING.md) for selection and interrupted imports.

## Privacy model

Oblivion protects storage boundaries and controls a Safe's network path. It is
**not an anonymity guarantee**, and cloud API mode is **not air-gapped**.

- A remote model provider receives the context sent by its client. Tor does not
  conceal your provider account or API key from that provider.
- Encryption protects closed volumes. While work runs, plaintext and unlocked
  keys exist in memory, and authorized processes can read their data.
- On desktop systems, the outer OS and hypervisor can observe terminal content,
  input and VM memory. Oblivion cannot neutralize a compromised host or control
  its swap, crash captures, terminal history and backups.
- Inside a Safe, `/tmp` is on its encrypted volume and is emptied at each opening;
  other runtime paths use RAM. The managed guest disables swap and core
  dumps. Persistent Safe writes stay inside its encrypted volume.
- A closed Safe's disk is not mounted by the controller or desktop. Cleanup
  failures remain visible as recovery states rather than successful locks.
- Your computer can still tell that you use Oblivion, and roughly when and how
  much. [What Oblivion does not hide](SECURITY.md#what-oblivion-does-not-hide-on-your-computer)
  lists what it can see.

Oblivion has not received an independent security audit. Local inference is not
part of 1.0.

## Platforms

| Platform | Status |
| --- | --- |
| **macOS, Apple Silicon (M3 or newer, macOS 15 or newer)** | Supported — CLI bootstrap and native bundle. |
| **Linux desktop, Debian-based amd64 and arm64** | Supported — APT desktop package; x86_64 tested on Debian 13 with KVM. |
| **Windows 11 x64 Pro/Enterprise** | Supported — ZIP bundle with `install.cmd` and HCS/Hyper-V; Home and ARM64 are not supported. See [Windows](docs/WINDOWS.md). |
| **Oblivion Live, a bootable USB system (amd64 and arm64)** | Tagged ISO builds are published for testing; physical-hardware qualification is ongoing. See [Live](docs/LIVE.md). |

Hardware virtualization is required everywhere; there is no slower software
fallback. The 0.1 beta images on the releases page are the previous product and
are not compatible with Oblivion 1.0.

## Documentation

- [Tested status and known limits](docs/PREVIEW.md)
- [Command reference](docs/CLI.md)
- [Agents and providers](docs/PROVIDERS.md)
- [Copying files](docs/FILES.md), [Share](docs/SHARING.md), [backups](docs/BACKUPS.md) and [passwords](docs/PASSWORDS.md)
- [Architecture](docs/ARCHITECTURE.md) and [security policy](SECURITY.md)
- [Mac installation](docs/MACOS-DISTRIBUTION.md), [Windows](docs/WINDOWS.md) and [Debian package](docs/DEBIAN.md) details

## Build and contribute

Use the Bun version pinned in [package.json](package.json):

```sh
bun install --frozen-lockfile
bun run check

# Build the private controller shared by desktop and Live; Docker is required
OBLIVION_ARCH=arm64 bun run build:runtime

# Build the outer bootable Live OS, including its matching controller
export OBLIVION_BUNDLE_CHANNEL=dev
export OBLIVION_DESKTOP_VERSION="1.0.0~dev1.$(git rev-parse --short=12 HEAD)"
OBLIVION_ARCH=amd64 bun run build:live
OBLIVION_ARCH=arm64 bun run build:live

# Build the development package for the trusted Debian controller layer
OBLIVION_ARCH=amd64 OBLIVION_DEB_VERSION=1.0.0~dev20261104 bun run build:deb
```

Controller output is written under `artifacts/oblivion-runtime-ARCH/`; the outer
Live ISO and inventories go under `artifacts/oblivion-stack-ARCH/`.
Verify `SHA256SUMS` in the selected output. Checksums detect damaged files; they are not signed
release provenance. Tagged image builds remain drafts and do not automatically
publish an image as a qualified release.

The [Debian package guide](docs/DEBIAN.md) covers dependencies, installation and
data-preserving removal for a dedicated controller or Debian runtime VM.
Native desktop packaging also needs the platform launcher and headless helper.
For terminal workflows and platform-specific commands, see the
[CLI reference](docs/CLI.md). The [repository map](docs/REPOSITORY.md) identifies
the shared runtime, desktop and Live components, historical documents and
generated artifacts; the [development guide](docs/DEVELOPMENT.md) explains
checks and preview workflows.

Contributions target `dev`, use synthetic fixtures and describe the trust boundary
a change affects. Start with [CONTRIBUTING.md](CONTRIBUTING.md). Good first
contributions are reproducible platform reports, terminal interaction bugs and
tests of interrupted cleanup. Report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md).

## Who makes it

Oblivion is an open-source project by [Exploita](https://exploita.ai), which
builds AI agents for security work: [web application testing](https://exploita.ai/products/web-security),
[internal networks](https://exploita.ai/products/edge) and
[reverse engineering](https://exploita.ai/products/rea). Oblivion runs on your
own computer. It needs no Exploita account and sends nothing to Exploita.

Oblivion is not affiliated with OpenAI, Anthropic or the OpenCode project.
Codex and Claude Code are products of their owners, with their own licenses and
terms.

Oblivion's source is MIT licensed. Third-party components, official clients and
Debian packages keep their own licenses. See [LICENSE](LICENSE) and
[NOTICE](NOTICE).
