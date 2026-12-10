#!/bin/sh
# Reproduce the Linux maintenance policy independently of the supervisor under review.
# Use the published x86-64 archive or the materialized retained ARM64 seed on its matching host.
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
case "$(uname -m)" in
  x86_64) target=linux-x86_64; archive_key=linuxArchiveSHA256; executable_key=linuxExecutableSHA256 ;;
  aarch64) target=linux-arm64; archive_key=arm64ArchiveSHA256; executable_key=arm64ExecutableSHA256 ;;
  *) echo "Unsupported native policy host" >&2; exit 1 ;;
esac
check "$archive_key" "$work/alpha2.tar.gz"
check sourceSHA256 "$work/project/policy.kelft"
tar -xf "$work/alpha2.tar.gz" -C "$work/install"
runtime="$work/install/rootfs"
compiler=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["retainedCompilers"][sys.argv[2]][7:])' "$receipt" "$target")
printf '%s  %s\n' "$compiler" "$runtime/compiler" | sha256sum --check
mkdir -p "$runtime/project" "$runtime/out" "$runtime/proc" "$runtime/dev"
/usr/bin/bwrap --unshare-all --die-with-parent --new-session --ro-bind "$runtime" / \
  --ro-bind "$work/project" /project --bind "$work/out" /out --dev /dev --proc /proc \
  --chdir /project --clearenv --setenv KELFT_CAPABILITIES "$(cat "$runtime/control/maximum.json")" \
  -- /compiler native-build /project/policy.kelft --project-root /project \
     --toolchain /control/toolchain.json -o /out/seed-policy
check "$executable_key" "$work/out/seed-policy"
cmp "$work/out/seed-policy" "$root/maintenance/seed-policy-$target"
