#!/bin/sh
set -eu
# zram is a Safe's only swap (zram.sh). While it has room, the kernel moves
# the pages used least there, however fast an agent allocates. Once it is
# almost full, a build that needs more would thrash every terminal in the
# Safe; then this opens the kernel's pressure valve, which ends the largest
# process instead (M-301). Kept open all the time, the valve also ended
# processes while zram was still empty: after a fast allocation, and after
# any earlier kill, since every generation of pages was then young.
valve=/sys/kernel/mm/lru_gen/min_ttl_ms
test -w "$valve" || exit 0
printf 'y' > /sys/kernel/mm/lru_gen/enabled
open=
while :; do
    total=0
    free=0
    while read -r name value _; do
        case $name in
            SwapTotal:) total=$value ;;
            SwapFree:) free=$value; break ;;
        esac
    done < /proc/meminfo
    # Without any swap, keep the valve open as before zram existed.
    if [ "$total" -eq 0 ] || [ $((free * 10)) -lt "$total" ]; then
        want=1000
    else
        want=0
    fi
    if [ "$want" != "$open" ]; then
        printf '%s' "$want" > "$valve"
        open=$want
    fi
    sleep 1
done
