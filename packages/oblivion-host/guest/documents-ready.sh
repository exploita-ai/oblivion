#!/bin/sh
set -eu
port=/dev/virtio-ports/oblivion.documents
while [ ! -c "$port" ]; do sleep 0.1; done
# Say which part failed: the host otherwise waits a minute for "ready".
if [ -e /run/oblivion-vault-prepared ]; then
    printf 'ready\n' > "$port"
else
    printf 'vault\n' > "$port"
fi
