#!/bin/bash
# Verify desktop delivery assets; the native installer or APT owns installation.
set -euo pipefail
export LC_ALL=C
umask 077

fail() {
  printf 'Oblivion: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'USAGE'
Usage:
  sh setup_mac_os.sh [--version TAG | --asset FILE.tar] [--check]
  sh setup_linux.sh  [--version TAG | --asset FILE.deb] [--check]

Run as your normal user. macOS requires an M3 chip or newer and macOS 15+.
Linux requires a compatible Debian-based host (amd64 or arm64) and uses
sudo only for APT installation. --check verifies the asset without installing.
Local assets need their matching FILE.sha256 in the same directory.
Without an asset or tag, select the latest published stable 1.x release.
An RC requires its exact public tag, e.g. --version v1.0.0-rc.2.
The standalone bootstrap (bash install.sh) defaults to macOS.
USAGE
}

release_version() {
  local pattern='^v(1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))(-rc\.([1-9][0-9]*))?$'
  [[ ${#1} -le 65 && $1 =~ $pattern ]] || fail "Unsupported release tag '$1'; expected v1.X.Y or v1.X.Y-rc.N."
  printf '%s' "${BASH_REMATCH[1]}"
  [[ -z ${BASH_REMATCH[5]:-} ]] || printf '~rc%s' "${BASH_REMATCH[5]}"
}

fetch() {
  # Ignore user curl configuration; only the fixed GitHub release endpoint and
  # its HTTPS asset redirects participate in this download.
  local progress=(--silent --show-error)
  # A bundle takes minutes: show its progress to a person at a terminal.
  if [[ $3 -gt 1048576 && -t 2 ]]; then progress=(--progress-bar); fi
  /usr/bin/curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --location "${progress[@]}" --retry 2 --connect-timeout 15 \
    --max-filesize "$3" --output "$2" --write-out '%{http_code}' "$1"
}

supported_mac() {
  # Nested virtualization starts with M3. Say so before a download of almost 2 GB.
  case "$1" in
    'Apple M1'|'Apple M1 '*|'Apple M2'|'Apple M2 '*)
      fail "Oblivion needs a Mac with an M3 chip or newer. This Mac has an ${1% (Virtual)} chip." ;;
  esac
}

checksum_digest() {
  local line=$1 name=$2 digest=${1:0:64}
  [[ $digest =~ ^[0-9a-f]{64}$ && ${line:64:2} == '  ' && ${line:66} == "$name" ]] \
    || fail "Invalid checksum record for $name."
  printf '%s' "$digest"
}

verify_digest() {
  local actual
  case "$3" in
    macos) actual=$(/usr/bin/shasum -a 256 < "$1") || fail "Cannot hash $1." ;;
    linux) actual=$(/usr/bin/sha256sum < "$1") || fail "Cannot hash $1." ;;
    *) fail 'Unsupported checksum platform.' ;;
  esac
  [[ ${actual:0:64} == "$2" ]] || fail "SHA-256 mismatch for ${1##*/}."
}

verify_asset() {
  local directory=$1 asset=$2 platform=$3 line expected
  [[ $(/usr/bin/wc -c < "$directory/checksum") -eq $((67 + ${#asset})) ]] \
    || fail 'Expected exactly one checksum record.'
  IFS= read -r line < "$directory/checksum" || fail 'Cannot read checksum.'
  expected=$(checksum_digest "$line" "$asset")
  verify_digest "$directory/$asset" "$expected" "$platform"
}

validate_archive() {
  local archive=$1 root=$2 directory=$3 member line
  /usr/bin/tar -tf "$archive" > "$directory/archive.paths" || fail 'Cannot read bundle archive.'
  /usr/bin/tar -tvf "$archive" > "$directory/archive.types" || fail 'Cannot inspect bundle archive.'
  [[ -s "$directory/archive.paths" ]] || fail 'Empty bundle archive.'
  while IFS= read -r member; do
    member=${member%/}
    [[ $member == "$root" || $member == "$root/"* ]] || fail 'Unexpected archive root.'
    case "/$member/" in
      *'/../'*|*'/./'*|*'//'*) fail 'Unsafe archive path.' ;;
    esac
    [[ $member != *\\* && ! $member =~ [[:cntrl:]] ]] || fail 'Unsupported archive path.'
  done < "$directory/archive.paths"
  while IFS= read -r line; do
    case "$line" in
      -*|d*) ;;
      *) fail 'Bundle archive must contain only regular files and directories.' ;;
    esac
  done < "$directory/archive.types"
}

cleanup() {
  [[ -z ${oblivion_install_work:-} ]] || /bin/rm -rf -- "$oblivion_install_work"
}

latest_release() {
  local latest tag
  printf 'Finding the latest published stable release…\n' >&2
  latest=$(/usr/bin/curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --location --fail --silent --show-error --retry 2 --connect-timeout 15 \
    --output /dev/null --write-out '%{url_effective}' https://github.com/exploita-ai/oblivion/releases/latest) \
    || fail 'Cannot resolve the latest published release.'
  [[ $latest != https://github.com/exploita-ai/oblivion/releases ]] \
    || fail 'No stable release is published yet. Use a verified local asset or an exact public RC tag.'
  [[ $latest == https://github.com/exploita-ai/oblivion/releases/tag/* ]] || fail 'Unexpected latest release URL.'
  tag=${latest##*/}
  [[ $tag != *-rc.* ]] || fail 'The latest stable release must not be an RC.'
  printf '%s' "$tag"
}

release_asset() {
  local tag=$1 asset=$2 directory=$3 platform=$4 code line part part_digest count=0
  local base="https://github.com/exploita-ai/oblivion/releases/download/$tag"
  printf 'Downloading %s from %s…\n' "$asset" "$tag" >&2
  code=$(fetch "$base/$asset.sha256" "$directory/checksum" 1024) || fail 'Checksum download failed.'
  [[ $code == 200 ]] || fail "Release $tag has no public checksum for $asset (HTTP $code). Use a verified local asset for a draft or development build."
  code=$(fetch "$base/$asset" "$directory/$asset" 1992294400) || fail 'Bundle download failed.'
  if [[ $code == 404 ]]; then
    code=$(fetch "$base/$asset.parts.sha256" "$directory/parts" 16384) || fail 'Part inventory download failed.'
    [[ $code == 200 ]] || fail "No complete or split bundle is published for $tag (HTTP $code)."
    : > "$directory/$asset"
    while IFS= read -r line || [[ -n $line ]]; do
      count=$((count + 1))
      [[ $count -le 99 ]] || fail 'Too many bundle parts.'
      printf -v part '%s.part%02d' "$asset" "$count"
      part_digest=$(checksum_digest "$line" "$part")
      code=$(fetch "$base/$part" "$directory/$part" 1992294400) || fail "Download failed: $part."
      [[ $code == 200 ]] || fail "Missing bundle part $part (HTTP $code)."
      verify_digest "$directory/$part" "$part_digest" "$platform"
      /bin/cat "$directory/$part" >> "$directory/$asset"
      /bin/rm "$directory/$part"
    done < "$directory/parts"
    [[ $count -ge 2 ]] || fail 'A split bundle requires at least two ordered parts.'
  elif [[ $code != 200 ]]; then
    fail "Bundle download failed (HTTP $code)."
  fi
}

install_macos() {
  local directory=$1 asset=$2 product=$3 check=$4 root="oblivion-$3-darwin-arm64"
  validate_archive "$directory/$asset" "$root" "$directory"
  /bin/mkdir "$directory/extracted"
  /usr/bin/tar --no-same-owner --no-same-permissions -xf "$directory/$asset" -C "$directory/extracted"
  local bundle="$directory/extracted/$root"
  [[ -f $bundle/install.sh && -x $bundle/bin/oblivion ]] || fail 'The bundle is missing its native installer.'
  if [[ $check == yes ]]; then
    printf 'Verified macOS asset: %s (%s). No installation performed.\n' "$asset" "$product"
    return
  fi
  printf 'Checksum verified. Running the native installer…\n' >&2
  /bin/sh "$bundle/install.sh"
  printf 'Oblivion installed. Run ~/.local/bin/oblivion to start.\n'
}

install_linux() {
  local package=$1 arch=$2 product=$3 check=$4
  [[ $(/usr/bin/dpkg-deb -f "$package" Package) == oblivion-desktop \
    && $(/usr/bin/dpkg-deb -f "$package" Architecture) == "$arch" \
    && $(/usr/bin/dpkg-deb -f "$package" Version) == "$product" ]] \
    || fail 'Unexpected desktop package name, architecture or version.'
  if [[ $check == yes ]]; then
    printf 'Verified Debian asset: %s (%s). No installation performed.\n' "${package##*/}" "$product"
    return
  fi
  [[ -x /usr/bin/sudo ]] || fail 'Install sudo or ask an administrator to install the verified package with APT.'
  printf 'Checksum verified. APT requires administrator approval to install the package and its dependencies.\n' >&2
  # APT reads the package as its unprivileged _apt user. Only this account can
  # still change the folder, so letting others read the verified package keeps
  # it as verified, and APT installs it without a sandbox warning.
  /bin/chmod 0711 "${package%/*}" && /bin/chmod 0644 "$package" \
    || fail 'Cannot let APT read the verified package.'
  /usr/bin/sudo /usr/bin/apt-get install -- "$package"
  printf 'Oblivion installed. Run oblivion as your normal user.\n'
  if [[ ! -c /dev/vhost-vsock ]]; then
    printf 'Missing /dev/vhost-vsock. Ask an administrator to load vhost_vsock (sudo modprobe vhost_vsock).\n' >&2
  fi
  if [[ ! -c /dev/kvm ]]; then
    printf 'Missing /dev/kvm. Enable hardware virtualization and boot a KVM-capable kernel.\n' >&2
  fi
}

main() {
  local platform=macos tag='' local_asset='' check=no arch=arm64 prefix suffix
  local asset product version tmp=${TMPDIR:-/tmp}
  local pattern='^(1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))([-~](rc[1-9][0-9]*|dev[1-9][0-9]*\.[0-9a-f]{12}))?$'
  case "${1:-}" in
    --macos) shift ;;
    --linux) platform=linux; shift ;;
  esac
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --help|-h) usage; return ;;
      --version|--asset)
        [[ $# -ge 2 && -n $2 && $2 != --* && -z $tag && -z $local_asset ]] \
          || fail 'Specify either --version TAG or --asset FILE once.'
        if [[ $1 == --version ]]; then tag=$2; else local_asset=$2; fi
        shift 2
        ;;
      --check) check=yes; shift ;;
      *) fail "Unknown argument: $1" ;;
    esac
  done
  [[ $EUID -ne 0 ]] || fail 'Run as your normal user, without sudo.'
  case "$platform" in
    macos)
      [[ $(/usr/bin/uname -s) == Darwin && $(/usr/bin/uname -m) == arm64 ]] \
        || fail 'This installer requires native macOS Apple Silicon.'
      version=$(/usr/bin/sw_vers -productVersion)
      [[ ${version%%.*} =~ ^[0-9]+$ && ${version%%.*} -ge 15 ]] || fail 'macOS 15 or newer is required.'
      [[ $check == yes ]] || supported_mac "$(/usr/sbin/sysctl -n machdep.cpu.brand_string)"
      prefix=oblivion-
      suffix=-darwin-arm64.tar
      ;;
    linux)
      [[ $(/usr/bin/uname -s) == Linux && -x /usr/bin/apt-get && -x /usr/bin/dpkg && -x /usr/bin/dpkg-deb ]] \
        || fail 'This installer requires Debian-based Linux with APT.'
      arch=$(/usr/bin/dpkg --print-architecture)
      case "$arch:$(/usr/bin/uname -m)" in
        amd64:x86_64|arm64:aarch64) ;;
        *) fail 'This installer requires native amd64 or arm64 Linux.' ;;
      esac
      prefix=oblivion-desktop_
      suffix="_$arch.deb"
      ;;
  esac
  if [[ -n $local_asset ]]; then
    [[ $local_asset == /* ]] || local_asset="$PWD/$local_asset"
    asset=${local_asset##*/}
    [[ $asset == "$prefix"*"$suffix" && -f $local_asset && -f $local_asset.sha256 ]] \
      || fail "Expected a local ${prefix}VERSION$suffix file and its .sha256 sidecar."
    version=${asset#"$prefix"}
    version=${version%"$suffix"}
    [[ ${#version} -le 64 && $version =~ $pattern ]] || fail 'Invalid local asset version.'
    product=${version/-/\~}
    [[ $(/usr/bin/wc -c < "$local_asset.sha256") -le 1024 ]] || fail 'Checksum file is too large.'
  else
    [[ -x /usr/bin/curl ]] || fail 'Install curl to download release assets, or use --asset FILE.'
    [[ -n $tag ]] || tag=$(latest_release)
    product=$(release_version "$tag")
    asset="$prefix${product/\~/-}$suffix"
  fi
  [[ $tmp == /* ]] || fail 'TMPDIR must be an absolute path.'
  oblivion_install_work=$(/usr/bin/mktemp -d "${tmp%/}/oblivion-install.XXXXXXXX")
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM
  if [[ -n $local_asset ]]; then
    /bin/cp "$local_asset" "$oblivion_install_work/$asset"
    /bin/cp "$local_asset.sha256" "$oblivion_install_work/checksum"
  else
    release_asset "$tag" "$asset" "$oblivion_install_work" "$platform"
  fi
  verify_asset "$oblivion_install_work" "$asset" "$platform"
  if [[ $platform == macos ]]; then
    install_macos "$oblivion_install_work" "$asset" "$product" "$check"
  else
    install_linux "$oblivion_install_work/$asset" "$arch" "$product" "$check"
  fi
}

if [[ -z ${BASH_SOURCE[0]:-} || ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
