"""Build the receipt-aware supervisor from a verified, materialized Linux x64 seed."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def build(installation, sources, output):
    output.mkdir()
    manifest = json.loads((installation / "manifest.json").read_bytes())
    supervisor = json.loads((installation / "supervisor.json").read_bytes())
    host = supervisor["hostBoundary"]
    host["systemReceipt"] = "ubuntu-boundary-v1"
    files = {"supervisor": "supervisor.c", "candidate": "candidate.h", "cross": "cross.h",
             "crossFormats": "cross-formats.h", "ubuntuBoundary": "ubuntu-boundary.h"}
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
