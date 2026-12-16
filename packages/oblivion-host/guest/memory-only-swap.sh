#!/bin/sh
# Succeeds only if every active swap is compressed memory (zram) with no
# backing disk, so nothing of this Safe can be written out of RAM.
exec awk 'NR > 1 {
    if ($1 !~ /^\/dev\/zram[0-9]+$/) exit 1
    backing = ""
    if ((getline backing < ("/sys/block/" substr($1, 6) "/backing_dev")) > 0 && backing != "none") exit 1
}' /proc/swaps
