#!/bin/sh
set -eu
umask 077
mountpoint -q /vault
# Package managers and builds need more temporary space than a small RAM disk.
# Keep /tmp in this Safe's encrypted volume and empty it at every opening.
rm -rf /vault/.oblivion-tmp
install -d -m 1777 /vault/.oblivion-tmp
mount --bind /vault/.oblivion-tmp /tmp
systemd-tmpfiles --create --prefix=/tmp
# The only swap is compressed memory (zram.sh). memory-valve.sh ends the
# largest process once it is almost full, before every terminal freezes.
# An import runs as root and a Share as the Safe's user: an empty staging
# folder left by either belongs to neither (W-305). One that holds an
# unfinished transfer stays for its own cleanup.
rmdir /vault/state/.oblivion-share 2>/dev/null || true
mkdir -p /vault/home /vault/workspace /vault/state /vault/config /tmp/oblivion-cache
chown 1000:1000 /vault/home /vault/workspace /vault/state /vault/config /tmp/oblivion-cache
chmod 0700 /vault/home /vault/workspace /vault/state /vault/config /tmp/oblivion-cache
mkdir -p /vault/home/.oblivion-file-staging
chown 1000:1000 /vault/home/.oblivion-file-staging
chmod 0700 /vault/home/.oblivion-file-staging
mkdir -p /vault/.oblivion-inbox /vault/imports
chown 1001:1000 /vault/.oblivion-inbox /vault/imports
chmod 0700 /vault/.oblivion-inbox
chmod 0750 /vault/imports
# Only a finished preparation leaves this marker. documents-ready.sh reports
# its absence at once instead of leaving the host to wait.
: > /run/oblivion-vault-prepared
