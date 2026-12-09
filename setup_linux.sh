#!/bin/sh
set -eu
root=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
exec /bin/bash "$root/install.sh" --linux "$@"
