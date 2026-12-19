# Copying files

Nothing on your computer is mounted in a Safe. Files enter and leave through an
explicit, reviewed copy.

```sh
oblivion safe open research
oblivion files import --safe research --source ./project --name project
oblivion files list --safe research workspace/project --json
oblivion files export --safe research --path workspace/project --destination ./exports

# Copy selections from different folders into one reviewed collection
oblivion files import --safe research --source ./project --source ./notes --name research
oblivion close research
```

Imported files enter the Safe only through an explicit copy. Export destinations
must already exist and belong to your account, and no other account may write to
them. On Linux, write access for your own private group is allowed: Debian and
Ubuntu give each account one, so folders made there with `mkdir` are accepted.
On Windows a folder owned by Administrators is also accepted, as is any
folder made from an elevated prompt. Otherwise the export stops before copying
and names `destination_not_controlled`. Files shared by agents in one Safe remain shared by those
agents; they can read and modify them according to guest permissions.

Files lets you select items across directories and pages, inspect the selected
items, and name a collection before review. The CLI repeats `--source` for import
or `--path` for export; multiple selections require `--name`. One approved
manifest covers the whole collection, including destination names and overlapping
selections. A single selected item keeps its existing layout.

In the manager, **Files** opens one panel with two panes: **This computer**
and the Safe's files. Breadcrumbs show each folder, **Tab** switches panes,
**Space** selects items across folders, **Enter** opens folders, and **I** or
**E** copies the selected items into the Safe or out to this computer. Drag
and drop, **P** (**Enter path**, including local `file://` URLs) and **D**
(desktop picker) add local paths to the host pane; dropping local files while
the Safe pane is focused imports them, and dropping one local folder there
while Safe items are selected exports the selection into that folder. The same panel opens from
the manager's documents mode and with **F7** inside a Safe. **M** keeps the
fuller menu, including USB transfers and recovery; **H** opens transfer
history consistent with `oblivion files status`.

Imports and exports run as per-item queue entries with their own state and
progress. Failed entries can be retried without repeating completed ones.
No host filesystem is mounted in a Safe and no Safe filesystem is mounted on
this computer: every copy uses the same bounded controller/transfer boundary
and manifest approval.

If an item already exists at the destination, the manager asks before copying:
**Replace existing**, **Rename new copy**, or **Skip this item**, with
**Apply to all** for the rest of a queue. Replacement is available only when a
single regular incoming file replaces an existing regular file; directories
and collections must be renamed or skipped. Nothing is overwritten silently.
The CLI refuses an existing destination unless you pass `--replace` explicitly
on a file copy (`--replace` cannot be combined with `--usb`), and the transfer
layer still accepts only a regular file for an atomic replacement. Manager
conflict checks use the same rule.

Export destinations can be picked from recent folders in the chooser. After a
published export, **Show in folder** opens the destination file or folder in
the local file manager. **Retry copy** starts a new reviewed operation instead
of silently repeating an uncertain one.

While attached to an agent or shell, **F7** opens Files and **F9** opens Network
for its Safe. **Esc** returns to the guest terminal.

Before approval, Oblivion prepares the selected content and shows recursive file
and folder counts, total bytes and the manifest digest. The same prepared
selection is used for the copy. The manager stays visible during preparation
and transfer, reports actual document bytes, and offers **Cancel**. Transferred
bytes reaching the total is followed by verification and publication, not an
immediate success claim. Cancellation near publication is reconciled against
the recorded outcome.

Terminal copies ask for confirmation after this review. Use `--yes` only to
approve an explicit unattended import or export. The manager uses its own
bounded event/approval channel and does not accept that bypass.

**Files → Transfers and recovery** checks the receiver's recorded outcome after
a copy, including a lost final reply. It can finish publication of a verified
copy without copying its source again, or discard only private incomplete
staging. Published output is kept. The latest 32 operation references stay in the
manager's RAM with their source details. After restarting the manager, **In this
Safe** lists the import records still held by the receiver. **Choose export
folder** reads export records only inside the directory you select again; no
global list of destination paths is saved. Select a record to check its current
outcome before recovery or discard. Listing alone never starts a copy.

After an interrupted import, `files status` waits briefly if the Safe is still
finishing the transfer. If the result is still unconfirmed, check status again
rather than starting another copy. This check does not publish or discard an
import.

```sh
oblivion files transfers --safe research --json
oblivion files transfers --safe research --destination ./exports --json
oblivion files status --safe research --operation COPY_ID --json
oblivion files recover --safe research --operation COPY_ID
oblivion files discard --safe research --operation COPY_ID
```

An export leaves only the copy in the destination folder. If it stops, for
example with Ctrl-C, Oblivion removes its unfinished files and then ends; on
macOS and Linux a second Ctrl-C, or closing the terminal, waits for that. Only a
crash or a forced quit leaves unfinished files, in the hidden folder
`.oblivion-transfers`. The next export to that folder removes them and tells
you. If the copy arrived but the export still ends with an error, Oblivion
keeps a small record there, without file contents. `oblivion files status`
uses it to show that the copy is complete, and then removes it.

Open the Safe first. For an export, add `--destination ./exports` to identify
its original destination directory. Recovery checks the current Safe opening
and the recorded destination identity. A published receipt describes the
original copy; it does not certify later edits to those files. An unknown result
does not trigger another copy automatically.

When choosing an agent in an existing Safe, **Enter** starts a new conversation
and **C** continues that agent's latest conversation for its current workspace.
Saved tasks can reopen their recorded native chat after completion and verified
cleanup, without submitting the task again. Each agent retains its native
history picker.
