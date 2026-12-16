#!/bin/sh
set -eu
# A Safe has a fixed share of the computer's memory. When its agents need
# more, the pages they use least are compressed in RAM instead of ending the
# agent. This is the only swap a Safe has: it never has a backing disk.
modprobe zram num_devices=1
device=/sys/block/zram0
if grep -qw zstd "$device/comp_algorithm"; then
    printf 'zstd' > "$device/comp_algorithm"
fi
awk '/^MemTotal:/ { printf "%d", $2 * 1024 }' /proc/meminfo > "$device/disksize"
mkswap /dev/zram0 > /dev/null
swapon --priority 100 /dev/zram0
# Compressed memory is cheap to read back: use it before dropping file cache,
# and read one page at a time.
printf '100' > /proc/sys/vm/swappiness
printf '0' > /proc/sys/vm/page-cluster
