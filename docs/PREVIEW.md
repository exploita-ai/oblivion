# Oblivion 1.0 — what has been tested and what has not

Oblivion 1.0 is distributed for Apple Silicon Macs, Debian-based Linux desktops
and Windows 11 x64 Pro/Enterprise. This page says what has been tested and what
has not. The detailed engineering records are the [acceptance matrix](ACCEPTANCE.md),
the [roadmap](oblivion1.0-roadmap.md) and the qualification notes under
[`qualification/`](qualification/). They are working documents, written in Italian.

## Use it with care

- **No independent security audit** has been done. Do not trust Oblivion with
  secrets whose loss would cause serious harm.
- **Keep your own copy of important files.** A lost archive or Safe password
  cannot be recovered.
- **1.0 uses one fresh installation format.** There is no migration from the
  0.1 beta, and a stored format that is not recognized is rejected without being
  modified.
- **The downloads are not signed with a commercial platform key.** The Mac
  bundle is signed ad hoc and the Windows bundle is unsigned; the installers
  check SHA-256 hashes, which detect a damaged or altered download but do not
  identify the publisher.

## Tested on real systems

These checks ran on installed or packaged builds of the release code, as a
person would do them:

- **macOS (M4 Pro, macOS 15.7.3; 24 GB):** installing, updating and keeping the
  Safes; creating, unlocking, locking, renaming, growing and deleting encrypted
  storage; opening Codex, Claude Code and OpenCode 2 and two Safes with different
  Tor exits; copying files in and out, backups and Share to a second archive;
  filling a Safe, RAM-only mode, automatic lock, crash recovery and repair;
  removing Oblivion with and without its Safes. On a 24 GB Mac, ten Safes were
  open together (documents, offline agents and online Tor agents) with the
  controller still reporting 7,476 MiB available, and closing them returned the
  controller to its baseline.
- **Debian 13 with KVM/QEMU (16 GB):** opening many Safe agents at once, Tor,
  Strict and Offline policies, SOCKS5 failure and recovery, file copies,
  backups, Share, growth, disk space reclamation and clean closure. With the
  pooled gateway configuration the bench reached ten online Safes; the default
  dedicated configuration admitted eight and refused the ninth with
  `insufficient_session_memory` instead of overcommitting the controller.
- **Windows 11 x64 with HCS/Hyper-V (32 GB):** the installed bundle built from
  the clean ISO completed seven cold starts with Tor ready and `IsTor: true`,
  then opened ten Safes in sequence with ten distinct Tor exit IPs, all `TOR
  READY` at 100%. The controller kept 5,256 MiB available with all ten open;
  closing them returned it to 11,583 MiB and `runtime stop` returned the host
  memory. File copies, backups, Share and software maintenance paths are covered
  by the Windows component checks and the shared test suite.
- **Common behaviour observed:** LUKS2 encryption with independent Safe keys,
  ephemeral RAM-only sessions, per-Safe gateways with no direct fallback, file
  copies by review and hash, encrypted backups and Share packages, family
  passwords, child Safes, automatic lock, native conversations and resume,
  growth of an open Safe and space returned after deletion.

## Not tested enough yet

- A single independent security audit or a full network capture proving that
  no traffic can leave a Safe outside Tor or SOCKS5 under every failure mode.
- Installing the final published download from a clean macOS account with the
  default Gatekeeper protections active. The Mac tests used the distributed
  bundle and fresh synthetic archives in an existing account.
- The interactive Windows UAC setup from a freshly downloaded ZIP on a clean
  machine: the clean-ISO Windows checks used an already installed QA profile and
  the bundle update path. Windows Home and ARM64 are outside the tested profile.
- Oblivion Live on physical hardware, and physical ARM64 Linux machines. The
  amd64 ISO was built and structurally verified; the arm64 builds are produced
  by the same pipeline.
- Claude Code first-use offline installation and every provider-account
  combination on every platform. Claude Code and provider logins depend on the
  provider's current terms and network behaviour.
- Copies interrupted at every stage, a completely full host disk, long
  multi-hour sessions and a real power loss while agents are writing.

## Known limits

- **The automatic lock stops agents.** A Safe locks after 15 minutes without
  keyboard, mouse or paste input, even while an agent works. Change it in
  Settings or with `oblivion settings idle`.
- **A crash or a power cut can lose the last minute of work.** Locking, closing
  and shutting down cleanly save first; after a crash Oblivion asks for
  [`oblivion repair-backing`](CLI.md#runtime-maintenance).
- **Many Safes are limited by memory.** Each Safe has a 2,048 MiB memory ceiling,
  unless you give it another with `safe resources`, with dynamic memory and a
  512 MiB working-set floor; the controller admits a
  new online Safe only when `MemAvailable` has room. New persistent Safes
  reserve 512 MiB and can be grown with `safe grow`. A 16 GB machine holds fewer
  online Safes than a 24–32 GB machine; admission refuses the next Safe rather
  than overcommitting.
- **The first connection can be slow.** A Safe usually connects through Tor in
  less than a minute; the bench saw up to about 44 seconds on a loaded Windows
  host. Some sites and providers refuse or limit Tor exits, including some free
  models of OpenCode.
- **Strict does not know your provider.** It blocks every destination until you
  allow one with `oblivion network rule allow` or under Network → Edit rules.
- **Copies leave out symbolic links and the executable bit**, and stop at 16,384
  files and folders. Pack a larger project in an archive first.
- **A backup opens with the password the Safe had when you made it**, also after
  you change the Safe's password.
- **Deleted space is reused inside the encrypted archive.** The host backing file
  does not shrink automatically; `oblivion runtime stop` and the maintenance
  commands return free space to the host.
- **The encrypted archive starts at about 15.5 GiB.** Stop the runtime and run
  [`oblivion runtime grow-storage GIB`](CLI.md#runtime-maintenance) for a larger
  one; it cannot be made smaller again.
- **Claude Code may wait after Ctrl+C on its first screens.** Press Ctrl+C again,
  or close the Safe.
- **Windows needs Hyper-V.** Use Windows 11 x64 Pro or Enterprise with hardware
  virtualization; setup requests administrator approval for its helper and may
  require one restart.

## Not in 1.0

- **OnionShare transfers from the CLI or manager.** The backend exists; the user
  interface is not complete.
- **Local models.** They are planned after 1.0.
- **Shared history between agents.** Each client keeps its own conversations.
- **Migration from the 0.1 beta.**

## Report a problem

Open an [issue](https://github.com/exploita-ai/oblivion/issues/new/choose) with
your operating system, hardware, Oblivion version and the output of
`oblivion --version`. Do not include passwords, keys, conversations or private
files. Report suspected vulnerabilities privately, as described in the
[security policy](../SECURITY.md).
