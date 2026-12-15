# Changelog

## 1.0.0-rc.3 — public preview for Apple Silicon Macs

Oblivion 1.0 is a new product. It shares no installation, storage format or
command with the 0.1 beta, and there is no migration from it.

### Added

- LUKS2 encryption for everything an agent saves: one archive for Oblivion and a
  separate volume, with its own key, for each workspace, called a Safe.
- Tor by default for everything an agent sends, with no fallback to a direct
  connection. You can use your own SOCKS5 proxy and choose between Open Internet,
  Strict and Offline policies.
- An ephemeral mode that keeps the whole session in RAM and saves nothing.
- The official Codex, Claude Code and OpenCode 2 clients, unmodified, each Safe in
  its own virtual machine.
- A native command for Apple Silicon Macs (M3 or newer, macOS 15 or newer) that
  works in your existing terminal.
- Reviewed file copies in and out of a Safe. No folder of the host is mounted.
- Encrypted backups, Share packages, family passwords and child Safes created by
  an agent.
- Claude Code is not included in the download. On a Mac, on Linux and on
  Windows the installer downloads it from the official npm registry and checks it against
  the pinned version. Each Safe installs that copy the first time you start
  Claude there, also when the Safe is offline, so nothing is downloaded through
  Tor.

### Fixed since release candidate 2

- `oblivion runtime stop` no longer fails when the runtime is already shutting
  down by itself.

### Removed

- The modified OpenCode client of the 0.1 beta, and its storage format.

### Known limits

The preview has not received an independent security audit. See
[what has been tested and what has not](docs/PREVIEW.md).

## 0.1.0-beta

The earlier product: a bootable live system with a modified OpenCode client. Its
images remain on the releases page and are no longer developed.
