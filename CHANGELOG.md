# Changelog

## 1.0.0 — 20 December 2026

Oblivion 1.0 is a new product. It shares no installation, storage format or
command with the 0.1 beta, and there is no migration from it. This release
publishes paired desktop bundles for Apple Silicon Macs, Debian-based Linux
desktops and Windows 11 x64 Pro/Enterprise, plus Live ISO builds for amd64 and
arm64.

### Added

- LUKS2 encryption for everything an agent saves: one archive for Oblivion and a
  separate volume, with its own key, for each workspace, called a Safe. New
  Safes reserve 512 MiB and can grow while open or automatically when needed.
- Tor by default for everything an agent sends, with no fallback to a direct
  connection. You can use your own SOCKS5 proxy and choose between Open Internet,
  Strict and Offline policies. Each online Safe has its own gateway VM by
  default; an opt-in pooled gateway mode hosts isolated Tor cells for several
  Safes in shared gateway VMs without sharing Tor, rules or proxy state.
- An ephemeral mode that keeps the whole session in RAM and saves nothing.
- The official Codex, Claude Code and OpenCode 2 clients, unmodified, each Safe in
  its own virtual machine. OpenCode 2.6 is pinned with default providers; Claude
  Code is downloaded from npm by the installer and installed offline into each
  Safe on first use.
- Native launchers for macOS Apple Silicon (Virtualization.framework), Linux
  desktops (QEMU/KVM) and Windows 11 x64 Pro/Enterprise (HCS/Hyper-V with an
  authenticated per-user broker and protected setup).
- Many Safes open at the same time: dynamic memory with a 2,048 MiB Safe ceiling
  and 512 MiB working-set admission, plus an opt-in pooled gateway mode. Ten
  Safes were opened together on 24 GB Macs and 32 GB Windows hosts.
- Online and automatic growth of a Safe, and recovery of deleted Safe space
  inside the encrypted archive.
- A unified Files panel with conflict choices and queues, reviewed copies in
  and out of a Safe, encrypted backups, Share packages, family passwords and
  child Safes created by an agent.
- Published Live image builds for amd64 and arm64 through the release workflow.

### Fixed since release candidate 2

- Windows HCS startup now waits for host Duplicate Address Detection to finish
  before attaching the guest NIC, fixing the gateway remaining at Tor 5%.
- Windows first-boot initialization now uses authenticated guest control.
- Runtime recovery, stop/idle shutdown, transport switching and busy-status
  responses are more reliable across macOS, Linux and Windows.
- File transfer, Share export/import, backup restore and password-change edge
  cases now report clear refusals and clean up unfinished work.
- The manager keeps Safe titles and paths off launcher command lines, avoids
  writing OpenTUI diagnostics to disk, and handles narrow terminals, Windows
  paths and copy refusals more clearly.

### Known limits

Oblivion has not received an independent security audit. Some platforms and
features still need additional qualification; see
[what has been tested and what has not](docs/PREVIEW.md).

## 0.1.0-beta

The earlier product: a bootable live system with a modified OpenCode client. Its
images remain on the releases page and are no longer developed.
