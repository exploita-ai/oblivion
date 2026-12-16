# Safe passwords

Each Safe has its own password. To change it, unlock Oblivion, close the Safe,
and choose **Settings → Change password**, or run:

```sh
oblivion safe password research
```

Oblivion lists the Safes that use this password, asks you to type `CHANGE`, then
asks for the current password and the new one. Nobody can recover a forgotten
password: without it, the Safe stays encrypted.

Two things keep the old password: backups you already exported, and any old copy
of the archive.

## Safes created by an agent

A Safe created by an agent uses the password of the Safe that created it. They
form a family: a change applies to all of them, and all of them must be closed.
Other Safes can stay open. Every Safe still has a separate encrypted volume and
data key. The change replaces the wrappers that the password opens; it does not
rewrite files or replace those data keys.

To see the list before a change:

```sh
oblivion safe password preview research --json
```

Passwords never enter process arguments. The manager uses the preview's digest
with `--confirmed-plan SHA`; a changed family or header requires a fresh review.
The controller also binds the operation to the current unlocked Oblivion opening.

The current password is checked on its own, with no effect, before the new
one is asked: a wrong one is said at once. Before writing, the controller
checks each real volume keyslot. It journals
the old and new encrypted wrappers inside the encrypted general archive, then
replaces and reads back each LUKS2 token. The journal contains no plaintext
password or family capability. Once complete, obsolete wrappers are removed
from the journal; the member list and outcome remain inspectable.

## An interrupted change

Do not start another change or guess which password each member now accepts.
Inspect the recorded transaction:

```sh
oblivion safe password status --json
oblivion safe password recover TRANSACTION --complete
oblivion safe password recover TRANSACTION --rollback
```

`status` lists unfinished changes first, then the most recent, each with the
time it was last written (UTC); `--json` gives it as `updated`, in seconds
since the Unix epoch. Choose one recovery direction. Completion requires private `COMPLETE`
confirmation; rollback requires `ROLLBACK`. Recovery checks the entire original
member set and every current header before any writes. A replaced volume or
unknown header stops the operation for inspection. There is no automatic replay
after restart. Declined confirmation returns exit code 130.

While a transaction is pending, affected Safes cannot open, grow, create
children, enter Share or personal backup. Restoring another volume with that
family is also refused until recovery finishes. Unrelated families remain
independent. A pending record is not permission to discard or recreate a Safe.

## What a password change does not revoke

A previously exported personal backup retains its original password. A copied
old LUKS header plus its password can still recover the same unchanged family
capability and data keys. This operation is a password-wrapper update, not
compromise recovery or data-key revocation. Use [Share](SHARING.md) to create
separately keyed portable data; it has a different credential policy.

An old copy of the archive file `storage.raw` and the old password open your
Safes' current data, including files written after the change. Delete every old
copy you know of; for a clean start with new keys, copy out what you need and
make a new installation. On a Mac, Oblivion keeps `storage.raw` out of Time
Machine. On Linux, exclude `~/.local/share/oblivion` from your backup tool.

A child backed up after the change can still be restored independently with
its then-current password, without its mother. Real-LUKS2 regular-file fixtures
cover interrupted completion, rollback, unchanged keys, and standalone child
credentials. Installed-VM cold restore and power-loss qualification remain
release gates.
