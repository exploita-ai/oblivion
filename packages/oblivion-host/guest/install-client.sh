#!/bin/sh
# Claude Code's terms do not cover redistribution, so no image contains it. The
# pinned package is downloaded through this Safe's gateway on first use and
# kept in its encrypted system layer. Codex and OpenCode 2 are in the image.
set -eu
umask 077
case "${1:-}" in
    claude) ;;
    *) printf 'The requested official agent is not installed in this Safe image.\n' >&2; exit 127 ;;
esac
. /usr/lib/oblivion/guest/safe-environment.sh
if [ ! -r /run/oblivion-network/token ]; then
    printf 'Claude Code is downloaded the first time a Safe uses it, and this Safe is offline.\nOpen it with a network connection and run the command again.\n' >&2
    exit 69
fi
exec /usr/bin/sudo -n /usr/bin/python3 -I -B /usr/lib/oblivion/client-installer/install-agents.py first-use "$1" >&2
