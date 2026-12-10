"""Authenticate the native Ubuntu Bubblewrap executable and its loader closure."""
import contextlib
import hashlib
import os
import platform
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
from functools import lru_cache
from pathlib import Path

import apt
import apt_pkg


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else hash_chunks(stream)


def hash_chunks(stream):
    result = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        result.update(chunk)
    return result.hexdigest()


def protected(path, directory=False):
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                f"unprotected system directory {parent}")
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            f"unprotected system input {path}")
    return info


def host_abi(machine):
    abis = {
        "x86_64": ("amd64", 62, "/lib64/ld-linux-x86-64.so.2", "x86-64"),
        "aarch64": ("arm64", 183, "/lib/ld-linux-aarch64.so.1", "AArch64"),
    }
    require(machine in abis, f"unsupported Ubuntu boundary architecture {machine}")
    return abis[machine]


def ubuntu_archive_keyring():
    primary = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
    try:
        protected(primary)
        return primary
    except (FileNotFoundError, ValueError) as first:
        # ubuntu-keyring also ships its archive signing key in APT's trusted directory.
        alternate = Path("/etc/apt/trusted.gpg.d/ubuntu-keyring-2018-archive.gpg")
        try:
            protected(alternate)
        except (OSError, ValueError) as second:
            raise ValueError(f"no protected Ubuntu archive keyring: {first}; {second}") from second
        return alternate


def owner(path, arch):
    names = [str(path), str(path).removeprefix("/usr")]
    for name in names:
        query = subprocess.run(["/usr/bin/dpkg-query", "-S", name], capture_output=True, text=True)
        for line in query.stdout.splitlines():
            pkg, sep, file = line.partition(": ")
            if sep and file == name and re.fullmatch(r"[a-z0-9+.-]+(:" + arch + r")?", pkg):
                return pkg
    raise ValueError(f"no installed Ubuntu package owns {path}")


@lru_cache(maxsize=32)
def signed_index(filename, component, arch, scratch):
    index = Path(filename)
    require(index.parent == Path("/var/lib/apt/lists"), "unexpected Ubuntu index location")
    suffix = f"_{component}_binary-{arch}_Packages"
    prefix, found, compression = index.name.rpartition(suffix)
    require(found and compression in ("", ".lz4", ".xz", ".gz", ".zst"), "unsupported Ubuntu index format")
    release = index.with_name(prefix + "_InRelease")
    keyring = ubuntu_archive_keyring()
    for path in (release, index):
        protected(path)
    verified = subprocess.run(["/usr/bin/gpgv", "--keyring", keyring, "--output", "-", release],
                              check=True, capture_output=True, timeout=30).stdout.decode()
    stanza = apt_pkg.TagSection(verified)
    require(stanza.get("Origin") == "Ubuntu", "unexpected signed Release origin")
    wanted = f"{component}/binary-{arch}/Packages"
    hashes = [line.split() for line in stanza["SHA256"].splitlines() if line.strip()]
    ((expected, length, _),) = [row for row in hashes if len(row) == 3 and row[2] == wanted]
    require(re.fullmatch(r"[a-f0-9]{64}", expected) and int(length) <= 512 << 20, "invalid signed index")
    output = scratch / ("index-" + expected)
    if not output.exists():
        with subprocess.Popen(["/usr/lib/apt/apt-helper", "cat-file", index], stdout=subprocess.PIPE) as proc:
            with output.open("xb") as dst:
                remaining = int(length)
                while chunk := proc.stdout.read(min(1024 * 1024, remaining + 1)):
                    remaining -= len(chunk)
                    require(remaining >= 0, "package index exceeds signed size")
                    dst.write(chunk)
            require(proc.wait() == 0 and remaining == 0, "package index truncated")
    with output.open("rb") as stream:
        require(digest(stream) == expected, "package index differs from signed Ubuntu Release")
    return output


@lru_cache(maxsize=64)
def signed_package(index, name, version, arch):
    with index.open("rb") as stream:
        for stanza in apt_pkg.TagFile(stream):
            if (stanza.get("Package"), stanza.get("Version"), stanza.get("Architecture")) == (name, version, arch):
                return stanza["SHA256"], int(stanza["Size"]), stanza["Filename"]
    raise ValueError(f"{name} {version} missing from signed Ubuntu index")


def package_record(version, sources, scratch):
    observed = []
    for index, _ in version._cand.file_list:
        source = sources.find_index(index)
        trusted = bool(source and source.is_trusted)
        observed.append(f"{Path(index.filename).name} origin={index.origin!r} trusted={trusted}")
        if not (trusted and index.origin == "Ubuntu"):
            continue
        try:
            verified = signed_index(index.filename, index.component, index.architecture, scratch)
            expected, size, filename = signed_package(verified, version.package.shortname,
                                                      version.version, version.architecture)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            raise ValueError(f"{version.package.shortname} {version.version} {version.architecture}: "
                             f"{observed[-1]}: {error}") from error
        require(re.fullmatch(r"[a-f0-9]{64}", expected) and 0 < size <= 512 << 20,
                "invalid signed package digest or size")
        require(filename.startswith("pool/") and ".." not in Path(filename).parts,
                "unexpected signed package path")
        url = source.archive_uri(filename)
        if urllib.parse.urlsplit(url).scheme == "mirror+file":
            # APT's mirror list is a transport descriptor. Fetch only the signed
            # pool member from Ubuntu's HTTPS archive for this architecture.
            archives = {"amd64": "https://archive.ubuntu.com/ubuntu/",
                        "arm64": "https://ports.ubuntu.com/ubuntu-ports/"}
            require(version.architecture in archives, "unsupported Ubuntu archive architecture")
            url = archives[version.architecture] + filename
        return expected, size, url
    raise ValueError(f"{version.package.shortname} {version.version} {version.architecture} lacks an "
                     f"authenticated Ubuntu index: {'; '.join(observed)}")


def authenticated_member(path, cache, scratch, arch):
    version = cache[owner(path, arch)].installed
    require(version is not None and version.architecture == arch, f"{path} requires a native {arch} package")
    expected, size, url = package_record(version, cache._list, scratch)
    archive = scratch / expected
    if not archive.exists():
        for candidate in Path("/var/cache/apt/archives").glob(version.package.shortname + "_*.deb"):
            with candidate.open("rb") as stream:
                if digest(stream) == expected:
                    archive = candidate
                    break
        else:
            uri = urllib.parse.urlsplit(url)
            require(uri.scheme in ("http", "https"), f"unsupported package URI scheme {uri.scheme!r}")
            with urllib.request.urlopen(uri._replace(scheme="https").geturl(), timeout=45) as src, archive.open("xb") as dst:
                remaining = size
                while chunk := src.read(min(1024 * 1024, remaining + 1)):
                    remaining -= len(chunk)
                    require(remaining >= 0, "package exceeded authenticated size")
                    dst.write(chunk)
                require(remaining == 0, "package download truncated")
    with archive.open("rb") as stream:
        require(digest(stream) == expected, "package SHA-256 mismatch")
    names = {str(path).lstrip("/"), str(path).removeprefix("/usr/")}
    result = None
    with subprocess.Popen(["/usr/bin/dpkg-deb", "--fsys-tarfile", archive], stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as files:
            for entry in files:
                if entry.name.removeprefix("./") in names and entry.isfile():
                    require(result is None, "duplicate package member")
                    result = (digest(files.extractfile(entry)), entry.mode, entry.size)
        proc.stdout.read()
        require(proc.wait() == 0, "invalid Ubuntu package")
    require(result is not None, f"{path} missing from authenticated package")
    info = protected(path)
    with path.open("rb") as stream:
        actual = (digest(stream), stat.S_IMODE(info.st_mode), info.st_size)
    require(actual == result, f"{path} differs from authenticated Ubuntu package {version.version}")
    return f"{actual[0]} {actual[1]:o} {actual[2]} {path}\n"


def prepare():
    require(os.getuid() == 0, "requires administrator on Ubuntu")
    arch, machine, interpreter, cache_tag = host_abi(platform.machine())
    require(platform.freedesktop_os_release().get("ID") == "ubuntu", "expected Ubuntu")
    preload = Path("/etc/ld.so.preload")
    require(not preload.exists() or preload.stat().st_size == 0, "system preload configuration is unsupported")
    exe, loader = Path("/usr/bin/bwrap").resolve(strict=True), Path(interpreter).resolve(strict=True)
    env = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    os.environ.clear()
    os.environ.update(env)
    cache = apt.Cache()
    with tempfile.TemporaryDirectory() as tmp:
        def verify(path):
            require(str(path).startswith("/usr/") and not any(c.isspace() for c in str(path)), "unexpected system library path")
            return authenticated_member(path, cache, Path(tmp), arch)
        rows = [verify(exe), verify(loader)]
        # The kernel must invoke the interpreter whose closure we inspect.
        image = exe.read_bytes()
        require(image[:6] == b"\x7fELF\x02\x01", "expected little-endian ELF64 launcher")
        require(struct.unpack_from("<H", image, 18)[0] == machine, "unexpected Bubblewrap ELF machine")
        offset = struct.unpack_from("<Q", image, 32)[0]
        size, count = struct.unpack_from("<HH", image, 54)
        interpreters = []
        for i in range(count):
            at = offset + size*i
            if struct.unpack_from("<I", image, at)[0] == 3:
                start = struct.unpack_from("<Q", image, at+8)[0]
                length = struct.unpack_from("<Q", image, at+32)[0]
                interpreters.append(image[start:start+length])
        require(interpreters == [interpreter.encode() + b"\0"], "unexpected Bubblewrap ELF interpreter")
        # Resolve package dependencies without executing an unverified library
        # as administrator. The supervisor compares the actual loader resolution
        # to this receipt on each operation.
        listing = subprocess.check_output(["/sbin/ldconfig", "-p"], env=env, text=True)
        available = {}
        for line in listing.splitlines():
            match = re.fullmatch(r"\s*(\S+) \(libc6," + cache_tag + r"\) => (/\S+)", line)
            if match:
                available.setdefault(match[1], Path(match[2]))
        pending, seen = [exe, loader], {exe, loader}
        while pending:
            item = pending.pop()
            dynamic = subprocess.check_output(["/usr/bin/readelf", "-dW", item], env=env, text=True, timeout=5)
            require(not re.search(r"\((RPATH|RUNPATH|AUDIT|DEPAUDIT|FILTER|AUXILIARY)\)", dynamic),
                    f"unsupported dependency search or audit path in {item}")
            for name in re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic):
                require(name in available, f"unresolved Ubuntu dependency {name}")
                dep = available[name].resolve(strict=True)
                if dep not in seen:
                    seen.add(dep)
                    rows.append(verify(dep))
                    pending.append(dep)
        require(3 <= len(rows) <= 32, "unexpected dependency count")
    dest = Path("/var/lib/kelft")
    dest.mkdir(mode=0o755, exist_ok=True)
    protected(dest, directory=True)
    atomic(dest / "ubuntu-boundary-v1", "".join(rows).encode())
    if "--apt-refresh" not in sys.argv:
        atomic(dest / "prepare-ubuntu-boundary.py", Path(__file__).read_bytes())
        hooks = Path("/etc/apt/apt.conf.d")
        protected(hooks, directory=True)
        name = hooks / "95kelft-ubuntu-boundary"
        hook = b'DPkg::Post-Invoke { "/usr/bin/python3 -I /var/lib/kelft/prepare-ubuntu-boundary.py --apt-refresh || echo Kelft-boundary-refresh-failed >&2"; };\n'
        require(not name.exists() or name.read_bytes() == hook, f"existing {name} has different contents")
        atomic(name, hook)
    print(f"Verified {len(rows)} Ubuntu package inputs. Run kelft doctor --json as the application developer.")


def atomic(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        try:
            temp.write(content)
            temp.flush()
            os.fchmod(temp.fileno(), 0o644)
            os.fsync(temp.fileno())
            os.replace(temp.name, path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temp.name)


if __name__ == "__main__":
    try:
        prepare()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"Ubuntu boundary preparation failed: {error}")
