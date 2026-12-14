# Changelog

## 1.0.0-rc.3 — public preview for Apple Silicon Macs

Oblivion 1.0 is a new product. It shares no installation, storage format or
command with the 0.1 beta, and there is no migration from it.

### Added

- Run the official Codex, Claude Code and OpenCode 2 clients, unmodified, inside
  isolated virtual machines called Safes.
- A native command for Apple Silicon Macs (M3 or newer, macOS 15 or newer) that
  works in your existing terminal.
- Separate LUKS2 encryption for the archive and for each Safe, and a RAM-only mode
  that saves nothing.
- A network gateway for each Safe, through Tor or your own SOCKS5 proxy, with Open
  Internet, Strict and Offline policies.
- Reviewed file copies in and out of a Safe. No folder of the host is mounted.
- Encrypted backups, Share packages, family passwords and child Safes created by
  an agent.
- Claude Code is downloaded from the official npm registry the first time a Safe
  uses it. It is not included in the download.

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
