#!/bin/sh
set -u
case " $(cat /proc/cmdline) " in
    *" oblivion.pool="*) ;;
    *) exit 0 ;;
esac
# Kill and remove any remaining cell processes before the supervisor cgroup is
# torn down. The supervisor itself performs the normal per-cell destruction.
own=$(awk -F: '$1 == "0" { print $3; exit }' /proc/self/cgroup)
for cgroup in /sys/fs/cgroup/oblivion-pool-cell-* "/sys/fs/cgroup${own}/cell-0" "/sys/fs/cgroup${own}/cell-1" "/sys/fs/cgroup${own}/cell-2" "/sys/fs/cgroup${own}/cell-3"; do
    [ -d "$cgroup" ] || continue
    printf '1\n' > "$cgroup/cgroup.kill" 2>/dev/null || true
    for path in $(cat "$cgroup/cgroup.procs" 2>/dev/null); do
        kill -KILL "$path" 2>/dev/null || true
    done
done
for root in /run/oblivion-pool/cells/*; do
    [ -d "$root" ] || continue
    umount -l "$root" 2>/dev/null || true
done
rm -rf /run/oblivion-pool 2>/dev/null || true
