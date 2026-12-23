# Oblivion CLI

`oblivion` opens the manager. Use `oblivion --help` for the commands available
in your installation and `oblivion --version` for the installed version. In
the examples below, `research` is a Safe name. Commands that select an existing
Safe also accept its full ID from `oblivion safes`.

## Storage and Safes

| Command | What it does |
| --- | --- |
| `oblivion init` | Create the encrypted archive and open it, until `oblivion lock` or the automatic lock. |
| `oblivion init --reset-incomplete` | Review and discard an unfinished archive setup. Published storage is preserved. |
| `oblivion unlock` | Open an existing encrypted archive, until `oblivion lock` or the automatic lock. |
| `oblivion unlock --read-only` | Open the archive without writing to it. Saved Safes stay closed and are not listed; `run --ephemeral` starts temporary Safes, discarded when they close. Nothing you change is saved. |
| `oblivion ephemeral` | Enter RAM-only mode, until `oblivion lock` or the automatic lock. Closing an ephemeral Safe discards its contents. |
| `oblivion safes` | List Safe names, full IDs and current modes. |
| `oblivion status` | Say whether Oblivion is open and which Safes are open. With `--json`, print the complete state. It never starts Oblivion: when it is not running, it says so, and `--json` prints `{"runtime":"stopped"}`. |
| `oblivion safe open research` | Open the Safe offline for Files. |
| `oblivion safe open research --already-open` | Keep an open Safe available for Files. Fails without prompting if Oblivion or the Safe is locked. |
| `oblivion safe rename research "Field notes"` | Change the Safe's display name. |
| `oblivion safe grow research 4096` | Increase a persistent Safe to 4096 MiB. An open Safe grows in place while its files and agents keep running; a closed Safe grows through a verified copy. |
| `oblivion safe resources research` | Say the Safe's RAM and CPUs, and the most this computer can give one Safe. |
| `oblivion safe resources research --memory 6144 --cpus 4` | Give a saved Safe 6144 MiB of RAM and 4 CPUs from the next time it opens. Either option alone keeps the other value. An open Safe keeps what it started with until you close it and open it again. |
| `oblivion safe delete research` | Delete a closed Safe for good, after you type `DELETE`. Exported backups and Shares are not touched. |
| `oblivion close research` | Close and lock one Safe. |
| `oblivion lock` | Cut the network, let open Safes save for up to ten seconds, close them and lock the archive. |

A Safe gets 2048 MiB of RAM and 2 CPUs unless you choose otherwise, when you
create it with `oblivion run --name NAME --memory MIB --cpus N AGENT` or later
with `safe resources`. One Safe can get from 1024 MiB up to the controller's
memory less 2048 MiB, and from 1 CPU up to every processor of the computer, at
most 16. A RAM-only Safe always gets the default. The choice is saved with the
Safe in the encrypted archive; choosing the default values again makes the Safe
follow the default.

Renaming, growing, deleting, backing up, sharing and changing a password need an open
archive: run `oblivion unlock` first. Without it, `oblivion run`, `safe open` and
the manager ask for the archive password themselves, and the archive locks again
when the last Safe and the manager are closed.

An agent-created Safe can hold a saved task. Open the Safe, then use
`oblivion safe task status SAFE` or `oblivion safe task review SAFE`. Replace
`status` with `start`, `retry`, or `cancel` to control the task. Each action
supports `--json`. For start, retry or cancel, `--request ID` binds the action
to a specific creation request. Task review can print the saved task text.

Close the Safes in the affected family before changing its password. Use
`oblivion safe password preview SAFE --json` to review the members, then
`oblivion safe password SAFE` to apply the change. After interruption, inspect
`oblivion safe password status --json` before choosing `oblivion safe password
recover TRANSACTION --complete` or `--rollback`. [Passwords and recovery](PASSWORDS.md)

## Run an agent

```sh
oblivion run --name research codex
oblivion run --safe research codex resume --last
oblivion run --ephemeral --policy offline opencode2
oblivion shell --safe research
```

The supported agents are `codex`, `claude`, and `opencode2`. Put Oblivion's
options before the agent name. Arguments after it go unchanged to the client
inside the Safe. `--name` creates a new persistent Safe and `--safe` selects an
existing one. A plain `oblivion run codex` opens a new Safe and guides archive
setup if needed. Lock Oblivion before switching from an open persistent
archive to ephemeral mode. Authenticate inside each Safe using the agent's
own login flow. [Provider setup](PROVIDERS.md)

Other programs that run as your user can read the arguments of a running
command, for example with `ps`. A Safe name you type yourself, as in
`oblivion run --name research codex`, stays readable this way while the agent
runs; so do names and paths you type in `safe rename`, `files`, `backup` and
`share` commands. To open an existing Safe, use `--safe` with its full ID from
`oblivion safes`. The manager never puts names, file names or paths among the
arguments of the commands it starts, so `ps` does not show a Safe you name
there. It passes them in those commands' environment instead. On macOS and
Linux, other programs of your user and the administrator (root) can still read
that environment while the command runs, for example with `ps -wwE` on macOS or
in `/proc` on Linux. Other users of the computer cannot.

`shell` opens the Safe's tmux Workspace. Use `--policy offline` to set the
Safe's policy to Offline before opening the Workspace. In an interactive agent
or Workspace, **F7** opens Files and **F9** opens Network. **Esc** returns to the
running client. On macOS and Linux, **F6** leaves the Safe: the agent or the
Workspace gets the hangup of a closed terminal window, and you return to the
manager or to the shell where you ran the command. In the manager, choose
**Terminal** for an existing Safe to open its Workspace without an agent. An
agent started from the manager that you close yourself, for example with
Ctrl+C, leaves you in its Safe's Workspace; F6 or `exit` there returns to the
manager. The manager's **Ctrl+Q** locks Oblivion, and **Esc** offers
**Lock and exit**. A lock closes every Safe, also those whose agent you started
with `oblivion run` in another terminal. Leaving a locked manager stops nothing;
the runtime stops by itself once no Safe is open and no command uses it.

The Workspace keeps several terminals as tabs on its bottom line, as a desktop
terminal does. Click a tab to switch to it, **+ New** to open a terminal,
**Split** to divide the current one side by side and **x Close** to close it,
after a confirmation. **Alt+N** opens a terminal and **Alt+Left** and
**Alt+Right** switch, without Ctrl+B. Type `codex`, `claude` or `opencode2` in
any tab to start an agent there. **Ctrl+B** then **?** still lists tmux's
native shortcuts.

## Network and automatic lock

```sh
oblivion network status --safe research --json
oblivion network set --safe research --tor
oblivion network set --safe research --proxy-prompt
oblivion network set --safe research --policy strict
oblivion network rule allow --safe research api.example.com
oblivion network rule block --safe research "*.example.org:80"
oblivion network rule list --safe research
oblivion network rule remove --safe research api.example.com
oblivion proxy add office
oblivion proxy list --json
oblivion network set --safe research --proxy-profile office
oblivion proxy remove office
oblivion settings idle --json
oblivion settings idle --safe-minutes 15 --host-minutes 30
```

Each Safe defaults to Tor and the `open-internet` policy. `offline` blocks
agent network access. `strict` permits only destinations with an allow rule.
Oblivion does not add any for you, so until you allow your agent's provider,
`strict` blocks every destination, provider requests included. To choose a
transport or policy on launch, put `--tor`, `-x socks5h://HOST:PORT`,
`--proxy-profile NAME`, or `--policy MODE` before the agent. Use `network set`
to change one setting at a time on an already open Safe. Tor and SOCKS5 carry
TCP traffic without direct fallback.

A transport chosen on launch with `run` is saved for that Safe, and Oblivion
says so: the Safe uses it also the next times it opens, until `network set`
changes it. In `network status --json`, `egress.selected` is the transport the
Safe is set to use and `egress.in_use` the one carrying its traffic now; while
the network is not ready, for example while Tor connects or a proxy fails,
`in_use` is empty and the Safe is offline. During an active transport change,
`network status` can answer `CONNECTING` without waiting for the change command.
In JSON, `egress` and `network_status.tor_progress` are `null` until that command
finishes; the prior route and its last known progress cannot verify the new one.
A proxy that accepts the connection but never answers leaves the Safe offline
too, and Oblivion says that the proxy did not answer.

### Gateway mode

`oblivion status --json` reports `gateway_mode` (`dedicated` or `pooled`) and,
in pooled mode, `gateway_pool` with `cells` per VM, `max_vms`, `active_vms` and
`busy_cells`. The mode is selected by the controller configuration
(`script/oblivion/live-controller.json` or `/etc/oblivion/controller.json`):
`"gateway_mode": "dedicated"` is the default and keeps one gateway VM per
online Safe; `"gateway_mode": "pooled"` with `"gateway_pool"` (`cells`,
`memory_mib`, `cpus`, `max_vms`) uses isolated gateway cells. The manager's
System page shows the active mode and pool usage. Changing the mode applies to
new Safe network openings; close and reopen an online Safe to move it to the
other mode. Pooled mode trades the shared gateway kernel/QEMU boundary inside
one pool VM for lower memory per online Safe; cells have separate network
namespaces, NICs, UIDs, cgroups, proxies and Tor processes.

### Allow and block rules

Rules belong to one Safe and apply to every agent, shell and tool in it. Change
them on an open Safe with `network rule`, or in the manager under **Network →
Edit rules (E)**.

| Command | What it does |
| --- | --- |
| `network rule allow --safe SAFE DESTINATION[:PORT]` | Lets the Safe reach the destination under `strict`. |
| `network rule block --safe SAFE DESTINATION[:PORT]` | Blocks the destination under every policy, `open-internet` included. |
| `network rule remove --safe SAFE DESTINATION[:PORT]` | Removes the rule for that destination and port. |
| `network rule list --safe SAFE` | Prints one rule per line, then what the Safe recently blocked. `--json` prints the controller's record, in which a block rule has the action `deny`, with a `refused` list. |

DESTINATION is a public hostname such as `api.example.com`, `*.example.com` for
every subdomain of `example.com` but not `example.com` itself, or a public IPv4
or IPv6 address. Put an IPv6 address in brackets when you add a port, as in
`[IPV6]:8443`. A rule covers one port; PORT defaults to 443. A destination can
have one rule per port: allowing a blocked one replaces the block. When a
wildcard and an exact rule both match, a block wins. Local, private and reserved
names and addresses, such as `localhost`, `printer.local` or `192.168.1.20`,
cannot have a rule, because a Safe never reaches them. A Safe has at most 128
rules. With a persistent archive the rules are saved with the Safe; with a
read-only archive or in ephemeral mode they are not saved.

Changing the rules of a Safe whose agent is running interrupts its open
connections, as a transport change does.

Which destinations an agent needs depends on the client, its version and how
you sign in: an API key uses the provider's API hostname, while a browser or
device-code login also uses its sign-in pages. Oblivion has not yet qualified
these lists for the pinned clients and does not add them. Allow the hostnames
your provider documents, or the ones the Safe blocked.

#### Recently blocked

While an agent runs, the Safe's gateway notes each destination it refuses
because no rule allows it: the hostname or IP address, the port, how many times
and when last. `network rule list` prints them under **Recently blocked**, most
recent first:

```text
Recently blocked
api.example.net:443	3 times	2 minutes ago
```

With `--json`, each entry in `refused` has `destination`, `port`, `count` and
`age_seconds`. In the manager, **Network → Edit rules** lists them as
**Blocked**; press Enter on one and confirm to allow it.

Only Tor reaches onion services. In a Safe that uses a SOCKS5 proxy, the gateway
refuses every `.onion` address in every policy, whatever the rules, and never
sends the name to the proxy. The list marks such an address `needs Tor`
(`"needs_tor": true` in JSON) until you choose Tor or block it. In the manager
it shows as **Needs Tor**, and Enter opens the route choice instead of a rule.

The list keeps the 32 most recent destinations. Oblivion keeps these names only
in the gateway's memory while the Safe is open: they are never written to disk,
logs, diagnostics, backups or Shares, and they are gone when the Safe closes.
Only destinations that a rule could open appear: a destination you allow or
block leaves the list, and so does everything once you choose Open Internet or
Offline, except onion addresses that need Tor. Known telemetry collectors and
local or private addresses, which no rule can open, are not listed.

### Proxies

`proxy add NAME` and `network set --safe SAFE --proxy-prompt` accept a SOCKS5
URL or `HOST:PORT:USER:PASS` in a hidden terminal prompt. In the Network panel,
use **F9 → T → Paste SOCKS5 details**, or **F9 → T → Saved proxies** to use, add
and remove saved proxies.

`-x` and `--proxy` refuse a URL that contains a password: other programs on your
computer can read a command's arguments, and your shell may keep them in its
history. Give only the username, as in `socks5h://USER@HOST:PORT`, and Oblivion
asks for the password at a private prompt. A script can pipe the password
instead and add `--password-stdin`, with `network set`, `run` or `proxy add`:

```sh
pass show proxy/office | oblivion network set --safe research \
  -x socks5h://alice@192.0.2.10:1080 --password-stdin
```

Oblivion reads standard input to its end, at most 1,024 bytes, and drops one
final line break. `--password-stdin` refuses a terminal: there, leave it out
and type the password when asked.

While a Safe uses a SOCKS5 proxy, its gateway checks that the proxy accepts the
credentials: when the Safe's network, rules or agent change, within about 4
seconds after a connection through the proxy fails, and otherwise every 10
minutes. Each check is one connection the proxy can log, so an idle Safe makes
about six an hour. While checks fail, the next waits 4 seconds, then twice as
long each time, up to a minute. A failing proxy leaves the Safe without a
ready route: connections never fall back to Tor or to a direct connection.

The launcher resolves proxy hostnames using the system resolver when you enter
them and selects a public IPv4 address. The Safe or saved profile retains that
address and port. Enter the hostname again to refresh the address. Destination
names continue to resolve through the configured SOCKS5 server. Removing a
saved profile leaves active Safe connections unchanged.

#### A proxy on your own computer

The connection to the proxy does not start on your computer: it starts in the
Safe's gateway, a small isolated virtual machine or gateway cell inside
Oblivion's controller virtual machine. Addresses that lead inside Oblivion are therefore refused:

- `127.0.0.0/8`, such as `127.0.0.1:1080`: the gateway itself, which also runs
  the Safe's Tor.
- `10.0.2.0/24`, such as `10.0.2.2`: the QEMU network inside the controller.
  In QEMU, `10.0.2.2` usually means the computer that runs QEMU, but for the
  gateway that is Oblivion's controller, not your computer. On Linux the
  controller's own connection uses the same range.
- `10.88.0.0` to `10.88.0.3` and `10.89.0.0` to `10.89.0.3`: the links between a
  Safe, or an OnionShare transfer, and its gateway.

To use a proxy that runs on the computer where Oblivion runs, give that
computer's address on your local network, as a number, for example
`socks5h://192.168.1.20:1080`. A hostname must resolve to a public address, so a
`.local` name does not work. Make the proxy listen on that address, not only on
`127.0.0.1`, and let it accept connections there: check the proxy's own access
list and your computer's firewall. Other devices on that network may then reach
the proxy too, unless it requires a username and password.

The proxy, not Oblivion, resolves the names the Safe asks for and connects to
them. A name that leads to a loopback or private address, such as
`127.0.0.1.nip.io`, therefore reaches what the proxy's own computer can reach:
services that listen on its `127.0.0.1`, even those meant only for that
computer, and devices on its local network, such as the router. Oblivion refuses
private addresses given as numbers, but it cannot tell where a name leads
without resolving it outside the proxy, which would reveal the name. If agents
in the Safe must not reach that computer or its network, run the proxy on
another machine, limit what the proxy may connect to, or use Tor.

SOCKS5 is not encrypted. The proxy username and password, and every destination
name the Safe asks for, travel in clear text from the gateway to the proxy:
across Oblivion's virtual network on your computer, then across every network
between your computer and the proxy, such as your Wi-Fi and, for a remote proxy,
your Internet provider. Anyone who can capture traffic on the way can read them:
on your computer, programs allowed to capture network traffic, usually those
running as administrator; beyond it, other devices on your network, its router
and the networks in between. What the Safe sends over HTTPS stays encrypted. To
keep the credentials and names private, use Tor, or reach the proxy through an
encrypted tunnel, such as SSH or WireGuard, and give Oblivion the tunnel's end
on your computer as the proxy address. Only the short way from the gateway to
that tunnel then stays in clear text, on your computer.

Oblivion forwards no port from your computer. The gateway connects through QEMU
user networking inside the controller, and the controller reaches your network
as follows:

- **Mac:** through the Virtualization framework's NAT, for which your Mac is the
  router.
- **Linux:** through QEMU user networking.
- **Windows:** through a Hyper-V network that Oblivion creates with a private
  `/28` subnet. Your computer is that network's gateway, at the subnet's first
  usable address.

### Automatic lock

Setting an idle timer to `0` disables that timer. A timer omitted from an
update keeps its current value. Idle locking closes active agent sessions.

## Files

Open the Safe before browsing or copying. An export destination must be an
existing local directory.

```sh
oblivion safe open research
oblivion files import --safe research --source ./project
oblivion files list --safe research workspace/project --json
oblivion files export --safe research --path workspace/project --destination ./exports
oblivion files transfers --safe research --destination ./exports --json
oblivion files status --safe research --operation OPERATION --destination ./exports --json
```

A copy contains files and folders. Symbolic links inside a folder are left out,
and the review states how many. Executable permission is not copied. Imports and
exports never replace an existing item: choose another name with `--name`. A
selection can have at most 16,384 files and folders. To keep links, permissions
or a larger tree, pack the folder into one file first, for example with
`tar czf project.tgz project`, and copy that file.

Repeat `--source` or `--path` to select several items and give the collection a
`--name`. Copies normally show a manifest for approval. Use `--yes` only when
intentionally approving an unattended local copy. Copies can take an explicit
`--operation ID`. After an interruption, inspect the outcome with `files status`
first. Use `files recover` or `files discard` with the same Safe, operation ID
and, for local exports, the original `--destination`. Recovery can publish a
fully verified copy. Discard removes only incomplete staging.

The following options are specific to the Live profile. Get the device ID
with `runtime live-media --json`. Sources are relative to the selected USB.

```sh
oblivion runtime live-media --json
oblivion files import --safe research --usb DEVICE --source path/on/usb
oblivion files export --safe research --usb DEVICE --path workspace/project
oblivion files transfers --safe research --usb DEVICE --json
```

USB export requires approval and creates its own operation directory. Use
`--usb DEVICE` with `files status`, `files recover` or `files discard` to
inspect or manage USB export records. [Live controls and USB recovery](LIVE.md)

## Personal backup and Share

Unlock writable storage and close the Safe or Safes you want to export.

| Purpose | Export | Import |
| --- | --- | --- |
| Personal backup with original identity, native state and saved logins | `oblivion backup export --safe research ./research.luks` | `oblivion backup import ./research.luks` |
| Portable Share with new Safe identities and provider credential stores excluded | `oblivion share export --safe research ./research.oblivion-share` | `oblivion share import ./research.oblivion-share` |

For a personal backup, retain the original Safe password. Use `oblivion backup
status --json` to inspect an interrupted copy, `oblivion backup finish
TRANSACTION` to finish a verified import, and `oblivion backup discard
TRANSACTION` to discard incomplete staging. [Personal backup and recovery](BACKUPS.md)

Share also supports `share export --branch SAFE FILE` and `share export --all
FILE`. Select content with `--path`, `--chat`, `--exclude`, `--exclude-chat`, or
`--no-chats` as applicable to the export scope. Use `--no-chats` for a
files-only export, or `--chat` to select conversations from one Safe, not
both. Review messages and documents for any secrets they may contain. Use `--include-settings` on an all-Safes
export and `--apply-settings` at import if you want to transfer idle timers.
Use `oblivion share imports --json` to inspect imports and `oblivion share
discard TRANSACTION` to remove incomplete staging. [Share selection and recovery](SHARING.md)

## Runtime maintenance

- `oblivion runtime start`, `stop`, and `recover` manage the protected runtime.
- `oblivion runtime install-bundle BUNDLE` installs a desktop bundle. Use
  `runtime update BUNDLE` for updates. The standalone macOS/Linux profile also
  exposes `runtime install BUNDLE` and `runtime deploy BUNDLE`. APT-managed
  desktop installs use the package manager for installation and updates.
- On desktop installations, including the Debian package, `oblivion runtime gc`
  removes verified obsolete software and `oblivion runtime uninstall` removes
  your copy of the software while preserving encrypted data. Stop the runtime
  first. With the Debian package, run `runtime uninstall` before `apt remove`
  if you also want that copy gone.
- On desktop installations, including the Debian package and Windows,
  `oblivion runtime grow-storage GIB` enlarges the disk that holds your
  encrypted archive to `GIB` GiB, up to 1024. A new installation starts with
  16 GiB, which gives an archive of about 15.5 GiB. Lock Oblivion and run
  `oblivion runtime stop` first; on Windows the command asks for administrator
  approval. The disk only gets longer here: the next time you unlock Oblivion,
  it extends the archive to about 98% of the new size, while your Safes and
  files stay as they are. `oblivion status --json` then reports the new size as
  `general_bytes`. The disk cannot be made smaller again. The host gives the
  disk space only as the archive fills, so a size larger than your free space
  is accepted with a warning, but the archive can only store what fits there.
- On Live, `oblivion runtime choose-storage` lets you select a different
  storage mode after closing active work and stopping the controller.
- `oblivion repair-backing` checks the disk that holds your encrypted archive
  and Safes on a desktop installation. After a crash, a power cut or a forced
  stop, Oblivion can refuse to open until that disk is checked; the manager then
  shows **Repair storage backing**. Lock Oblivion, run the command, read what it
  will do and type `REPAIR`. It repairs the disk's filesystem, which can replay
  its journal; it needs no password and does not open your Safes. Oblivion Live
  does not use this command.

**Permanent removal on standalone macOS, Linux and Windows installations.**
`oblivion runtime atomic` requires the runtime to be stopped and an interactive
review. Confirming permanently removes the owned application installation and
its encrypted archive, including all Safes. External backups, exports and
snapshots remain separate copies.

On Windows, run the command from the matching verified bundle outside the
installation directory so Windows can remove the installed executable. See the
[Windows Atomic instructions](WINDOWS.md#permanent-removal-with-atomic).

On macOS and Linux, if removal is interrupted, run `runtime atomic` again
from the launcher path shown by the command. If the launcher was already
removed, reinstall with the matching bundle to finish the last cleanup step
and start with fresh storage.

See the installation guides for platform prerequisites and current acceptance.
[Desktop bundles](DESKTOP.md) · [Windows](WINDOWS.md) · [Debian packages](DEBIAN.md) · [Live](LIVE.md)
