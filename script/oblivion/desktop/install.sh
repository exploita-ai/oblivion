#!/bin/sh
set -eu
usage='Usage: install.sh [BUNDLE_DIRECTORY]'
case "${1:-}" in
-h | --help)
	echo "$usage"
	echo 'Installs Oblivion from this folder, or updates an installed Oblivion. Stop Oblivion first when updating.'
	exit 0
	;;
-*) echo "$usage" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo "$usage" >&2; exit 2; }
bundle=${1:-$(dirname "$0")}
[ -d "$bundle" ] || { echo "install.sh: $bundle is not a folder. $usage" >&2; exit 2; }
bundle=$(CDPATH= cd -P "$bundle" && pwd)
exec "$bundle/bin/oblivion" runtime install-bundle "$bundle"
