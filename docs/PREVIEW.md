# Oblivion 1.0 public preview

The preview is for Apple Silicon Macs with an M3 chip or newer, on macOS 15 or
newer. It is published so people can try Oblivion and report problems before
1.0. This page says what has been tested and what has not.

## Use it with care

- **No independent security audit** has been done. Do not trust the preview with
  secrets whose loss would cause serious harm.
- **Keep your own copy of important files.** A lost archive or Safe password
  cannot be recovered.
- **Later previews may need a fresh installation.** Storage formats can still
  change before 1.0, and there is no migration from the 0.1 beta.
- **The download is not signed with an Apple Developer ID.** The installer checks
  its SHA-256, which detects a damaged or altered file but does not identify the
  publisher.

## Tested on a real Mac

These checks ran on an M4 Pro with macOS 15.7.3, using the previous release
candidate:

- starting the controller and a Safe inside it, and opening the three official
  clients up to their version check;
- creating, unlocking, locking, renaming and growing encrypted storage;
- keeping files unchanged through three cold restarts;
- importing and exporting a file with matching contents;
- backing up a Safe and restoring it in a second, independent archive.

## Not tested enough yet

- Signing in and holding a full conversation with each provider, and resuming it
  after a restart.
- A network capture that proves no traffic leaves a Safe outside Tor or SOCKS5,
  including while a connection changes or fails. The rule is implemented and has
  component tests.
- Copies interrupted at every stage, several Safes opened at the same moment, and
  a full disk.
- Sharing Safes between two separate installations.
- Child Safes created by an agent with a real provider account.
- Memory use over long sessions.

## Not in the preview

- **OnionShare transfers.** The backend exists; there is no command or screen for it.
- **Local models.** They are planned after 1.0.
- **Linux, Windows and Oblivion Live downloads.** They build from source and will
  be published when they pass their own tests.
- **Shared history between agents.** Each client keeps its own conversations.

## Report a problem

Open an [issue](https://github.com/exploita-ai/oblivion/issues/new/choose) with
your Mac model, macOS version and the output of `oblivion --version`. Do not
include passwords, keys, conversations or private files. Report suspected
vulnerabilities privately, as described in the [security policy](../SECURITY.md).

The detailed engineering records are the [acceptance matrix](ACCEPTANCE.md), the
[roadmap](oblivion1.0-roadmap.md) and the
[release candidate 2 test log](qualification/RC2-MACOS.md). They are working
documents, written in Italian.
