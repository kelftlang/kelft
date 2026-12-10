"""Build the receipt-aware supervisor from a verified, materialized native Linux seed."""
import hashlib
import json
import platform
from pathlib import Path
import shutil
import subprocess
import sys


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def build(installation, sources, output):
    output.mkdir()
    manifest = json.loads((installation / "manifest.json").read_bytes())
    target = {"aarch64": "linux-arm64", "x86_64": "linux-x86_64"}.get(platform.machine())
    if not target or target != manifest["profile"]:
        raise ValueError(f"boundary requires a matching native build host for {manifest['profile']}")
    supervisor = json.loads((installation / "supervisor.json").read_bytes())
    host = supervisor["hostBoundary"]
    host["systemReceipt"] = "ubuntu-boundary-v1"
    files = {"supervisor": "supervisor.c", "candidate": "candidate.h", "cross": "cross.h",
             "crossFormats": "cross-formats.h", "ubuntuBoundary": "ubuntu-boundary.h"}
    if target == "linux-x86_64":
        # Reproduce the already reviewed transition, including its embedded source inventory.
        original = output / "reviewed-x64-sources"
        original.mkdir()
        for name in files.values():
            shutil.copyfile(sources / name, original / name)
        patch = sources / "ubuntu-x64-reviewed.patch"
        subprocess.run(["/usr/bin/patch", "--batch", "--forward", "--fuzz=0", "-p0",
                        "--input", str(patch)], cwd=original, check=True)
        # The reviewed x64 descriptor measured a CRLF on the header's final line.
        header = original / files["ubuntuBoundary"]
        content = header.read_bytes()
        if content.endswith(b"}\n"):
            header.write_bytes(content[:-1] + b"\r\n")
        sources = original
    identities = {key: digest((sources / name).read_bytes()) for key, name in files.items()}
    supervisor["sourceHash"] = digest(json.dumps(identities, sort_keys=True, separators=(",", ":")).encode())
    metadata = json.dumps(supervisor, indent=2) + "\n"
    (output / "supervisor.json").write_text(metadata)
    inputs = []
    for name in [*("rootfs/" + n for n in manifest["files"] if not n.startswith("policies/")),
                 "manifest.json", "supervisor.json"]:
        file = installation / name
        data = metadata.encode() if name == "supervisor.json" else file.read_bytes()
        inputs.append(dict(path=name, sha256=digest(data), size=len(data), mode=file.stat().st_mode & 0o777))

    def records(rows):
        return ",\n".join('{' + json.dumps(row["path"].lstrip("/")) + ',"' + row["sha256"][7:] +
                            '",' + str(row["size"]) + 'ULL,0' + format(row["mode"], "o") + '}' for row in rows)

    aliases = ",".join("{" + json.dumps(a["path"]) + "," + json.dumps(a["target"]) + "}" for a in host["aliases"])
    header = ['#define ENGINE_POLICY "{}"', '#define BWRAP_PATH "/usr/bin/bwrap"',
              '#define COMPILER_POLICY ' + json.dumps((installation / "rootfs/control/maximum.json").read_text()),
              'static const PinnedFile bundle_files[]={' + records(inputs) + '};',
              'static const PinnedFile host_inputs[]={' + records(host["inputs"]) + '};',
              'static const PinnedAlias host_aliases[]={' + aliases + '};',
              'static const char *empty_directories[]={"rootfs/project","rootfs/out","rootfs/proc","rootfs/dev","rootfs/control/package","rootfs/fixtures","rootfs/out/ledger"};']
    (output / "bundle-pins.h").write_text("\n".join(header) + "\n")
    subprocess.run(["/usr/bin/cc", "-Wall", "-Wextra", "-Werror", "-std=c17", "-O2",
                    "-D_FORTIFY_SOURCE=3", "-fstack-protector-strong", "-static", "-Wl,--build-id=none",
                    "-DKELFT_REBUILD_COMPILER=1", "-I", str(output), str(sources / "supervisor.c"),
                    "-o", str(output / "kelft-boundary")], check=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})


if __name__ == "__main__":
    build(*(Path(arg).resolve() for arg in sys.argv[1:]))
