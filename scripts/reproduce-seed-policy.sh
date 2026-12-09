#!/bin/sh
# Reproduce the Linux maintenance policy independently of the supervisor under review.
# Run on Linux x86-64 with Bubblewrap and the published alpha.2 tarball.
set -eu
archive=$(realpath "$1")
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
source_file=${2:-"$root/selfhost/toolchain/seed-refresh-policy.kelft"}
receipt="$root/maintenance/seed-policy.json"
value() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]].removeprefix("sha256:"))' "$receipt" "$1"; }
check() { printf '%s  %s\n' "$(value "$1")" "$2" | sha256sum --check; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/install" "$work/project" "$work/out"
cp "$archive" "$work/alpha2.tar.gz"
cp "$source_file" "$work/project/policy.kelft"
check linuxArchiveSHA256 "$work/alpha2.tar.gz"
check sourceSHA256 "$work/project/policy.kelft"
tar -xf "$work/alpha2.tar.gz" -C "$work/install"
runtime="$work/install/rootfs"
check linuxCompilerSHA256 "$runtime/compiler"
mkdir -p "$runtime/project" "$runtime/out" "$runtime/proc" "$runtime/dev"
/usr/bin/bwrap --unshare-all --die-with-parent --new-session --ro-bind "$runtime" / \
  --ro-bind "$work/project" /project --bind "$work/out" /out --dev /dev --proc /proc \
  --chdir /project --clearenv --setenv KELFT_CAPABILITIES "$(cat "$runtime/control/maximum.json")" \
  -- /compiler native-build /project/policy.kelft --project-root /project \
     --toolchain /control/toolchain.json -o /out/seed-policy
check linuxExecutableSHA256 "$work/out/seed-policy"
cmp "$work/out/seed-policy" "$root/maintenance/seed-policy-linux-x86_64"
