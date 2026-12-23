#!/usr/bin/env bash
# Installs groups of the packages that bin/msys2_pins.txt pins, in the MSYS2 of the Windows jobs: it downloads each one, checks it against its
# sha256 and installs the groups with a single pacman -U, since the packages of a group depend on each other.
#
#   bin/install_msys2_pins.sh <group>...
set -euo pipefail

[ $# -gt 0 ] || { echo "usage: $0 <group>..." >&2; exit 1; }
pins="$(dirname "${BASH_SOURCE[0]}")/msys2_pins.txt"
repo=${MSYS2_REPO:-https://repo.msys2.org/mingw/mingw64}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

files=()
for group in "$@"; do
  found=0
  while read -r pin_group sha256 file; do
    [ "$pin_group" = "$group" ] || continue
    found=1
    wget --tries=5 --waitretry=5 --timeout=30 --retry-on-http-error=404,500,502,503,504 -nv -P "$work" "$repo/$file"
    echo "$sha256  $work/$file" | sha256sum -c
    files+=("$work/$file")
  done < <(grep -v '^#' "$pins")
  if [ "$found" -eq 0 ]; then
    echo "No package of the group $group in $pins" >&2
    exit 1
  fi
done

# the toolchain group carries the merged runtime (gcc-libs) of its gcc, which conflicts with the split one the
# repository installs (libgcc, libstdc++ and cc-libs): the split is removed first, with the dependency check
# skipped because the pinned gcc-libs puts the same files right back
for group in "$@"; do
  if [ "$group" = "toolchain" ]; then
    pacman -Rdd --noconfirm mingw-w64-x86_64-libgcc mingw-w64-x86_64-libstdc++ mingw-w64-x86_64-cc-libs
    break
  fi
done

pacman -U --noconfirm "${files[@]}"
