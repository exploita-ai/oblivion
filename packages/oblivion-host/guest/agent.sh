#!/bin/sh
# Official agents execute inside this Safe with their own native histories.
set -eu
umask 077
. /usr/lib/oblivion/guest/safe-environment.sh
agent=${1:-}
case "$agent" in
    codex|claude|opencode2) shift ;;
    *) printf 'Choose codex, claude or opencode2.\n' >&2; exit 64 ;;
esac
# An agent in a full Safe often exits without saying why, and its window
# closes with it. A person at the terminal reads this before the agent opens.
free=$(df -Pk /vault 2>/dev/null | awk 'NR == 2 { print $4 }')
if [ -n "$free" ] && [ "$free" -lt 65536 ]; then
    # Closing a RAM-only Safe discards it, and oblivion safe grow refuses it.
    case " $(cat /proc/cmdline 2>/dev/null) " in
        *" oblivion.ram=1 "*) printf 'This RAM-only Safe is almost full. Delete files in it: a RAM-only Safe cannot grow.\n' >&2 ;;
        *) printf 'This Safe is almost full. Delete files in it, or make it larger while it stays open: oblivion safe grow SAFE MIB\n' >&2 ;;
    esac
    if [ -t 0 ] && [ -t 2 ]; then
        printf 'Press Enter to open the agent anyway.\n' >&2
        read -r _ || true
    fi
fi
if [ ! -x "/usr/lib/oblivion/agents/bin/$agent" ]; then
    /usr/lib/oblivion/guest/install-client.sh "$agent"
fi
if [ "$agent" = opencode2 ]; then
    # Native elected backends and their restarts belong to the Safe, not the
    # first attachment. No native option is inspected or rewritten here.
    exec /usr/bin/sudo -n -E /usr/lib/oblivion/guest/opencode-scope.sh "$@"
fi
. "/usr/lib/oblivion/guest/agent-profiles/$agent.sh"
# The native process owns its own history. No wrapper rewrites or mirrors it.
exec "/usr/lib/oblivion/agents/bin/$agent" "$@"
