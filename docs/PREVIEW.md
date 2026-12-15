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

These checks ran on an M4 Pro with macOS 15.7.3, as a person would do them, on
builds of this preview:

- installing, updating over an earlier build and keeping the Safes;
- doing everything from the Oblivion screen alone, as a new user: storage, a
  Safe, an agent, a backup, a password change, growing, sharing, deleting and
  restoring;
- creating, unlocking, locking, renaming, growing and deleting encrypted storage,
  with wrong, short and mismatched passwords;
- opening Codex, Claude Code and OpenCode 2 up to their sign-in screen, and two
  Safes at the same time with different Tor exits;
- cloning a project, installing its packages and running its tests in a Safe;
- leaving Tor only through the gateway: direct TCP, UDP, DNS and home network
  addresses were unreachable from a Safe, also for root. With a proxy that was
  wrong, silent or switched off the Safe stayed offline, and it connected again
  when the proxy came back;
- copying files and a project with its installed packages in both directions;
- backing up a Safe, deleting it and restoring it, and sharing a Safe without its
  logins with a second, separate installation;
- filling a Safe to the last byte: its files stayed intact, and it worked again
  once space was freed;
- RAM-only mode: after a lock, a marker written in a Safe was not found in
  Oblivion's disk image;
- locking, the automatic lock and a simulated Mac shutdown right after writing
  thousands of files: all of them were there at the next opening;
- pausing the virtual machine for minutes, as a sleeping Mac does, while an agent is
  open: the agent and its connection continued;
- killing every Oblivion process while two agents were open: the archive asked
  for a repair, and everything but the last seconds of work was intact;
- removing Oblivion with and without its Safes;
- a program that uses up all memory stops, and its Safe stays open.

## Not tested enough yet

- Signing in and holding a full conversation with each provider, and resuming it
  after a restart.
- A network capture that proves no traffic leaves a Safe outside Tor or SOCKS5,
  including while a connection changes or fails. The rule is implemented and has
  component tests.
- Copies interrupted at every stage, and a full Mac disk.
- Child Safes created by an agent with a real provider account.
- Memory use over long sessions.
- Closing the lid and shutting down a real Mac while agents work. Both were only
  simulated.

## Known limits

- **The automatic lock stops agents.** A Safe locks after 15 minutes without
  keyboard, mouse or paste input, even while an agent works. Change it in
  Settings or with `oblivion settings idle`.
- **A crash or a power cut can lose the last minute of work.** Locking, closing
  and shutting the Mac down save first. After a crash, Oblivion asks you to run
  [`oblivion repair-backing`](CLI.md#runtime-maintenance) before it opens again.
- **Two Safes can be online at once.** A third one asks you to close one first.
  Several agents can share the same Safe.
- **The first connection can be slow.** A Safe usually connects through Tor in
  less than a minute; we also saw almost three. Some sites and providers refuse or
  limit Tor exits, including the free models of OpenCode.
- **Strict does not know your provider.** It blocks every destination until you
  allow one with `oblivion network rule allow` or under Network → Edit rules,
  which also list what the Safe recently blocked. Oblivion does not yet add the
  hostnames each agent needs.
- **Copies leave out symbolic links and the executable bit**, and stop at 16,384
  files and folders. Pack a larger project in an archive first.
- **A backup opens with the password the Safe had when you made it**, also after
  you change the Safe's password.
- **The disk image does not shrink** when you delete files or Safes. The space is
  reused inside Oblivion.
- **Claude Code may wait after Ctrl+C on its first screens.** Press Ctrl+C again,
  or close the Safe.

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
