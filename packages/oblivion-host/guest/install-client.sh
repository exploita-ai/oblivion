#!/bin/sh
# Claude Code's terms do not cover redistribution, so no image contains it. On
# first use the pinned package is installed in this Safe's encrypted system
# layer, from the copy that the desktop installer downloaded (a read-only disk)
# or through this Safe's gateway. Codex and OpenCode 2 are in the image.
set -eu
umask 077
case "${1:-}" in
    claude) ;;
    *) printf 'The requested official agent is not installed in this Safe image.\n' >&2; exit 127 ;;
esac
. /usr/lib/oblivion/guest/safe-environment.sh
local_copy=
for serial in /sys/class/block/*/serial; do
    if [ "$(cat "$serial" 2>/dev/null)" = oblivion-clients ]; then local_copy=1; fi
done
if [ -z "$local_copy" ] && [ ! -r /run/oblivion-network/token ]; then
    printf 'Claude Code is installed the first time a Safe uses it. This Safe is offline,\nand Oblivion has no downloaded copy of Claude Code.\nOpen this Safe with a network connection. With the Debian package, Oblivion\ndownloads Claude Code when it starts while online; other desktop installers\ndownload it when they run again.\n' >&2
    exit 69
fi
exec /usr/bin/sudo -n /usr/bin/python3 -I -B /usr/lib/oblivion/client-installer/install-agents.py first-use "$1" >&2
