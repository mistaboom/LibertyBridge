"""Build the optional packet reader locally, without installing anything."""

import argparse
import platform
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "native/packet_reader.c"
EXTENSION = "libertybridge/_packet_reader.abi3.so"
MACHINES = {"amd64": "x86_64", "arm64": "aarch64"}
PACKAGED = {arch: f"deploy/{arch}/{Path(EXTENSION).name}" for arch in MACHINES}
SMOKE = """
import struct
import sys
sys.path.insert(0, '.')
from _packet_reader import scan_views
assert scan_views((("lan", False, bytes(24)),), lambda *_: None) == 0

def block(nanos):
    data = bytearray(136)
    struct.pack_into("=4I", data, 8, 1, 1, 64, len(data))
    struct.pack_into("=6IH", data, 64, 72, 1, nanos, 4, 4, 16, 68)
    struct.pack_into("=I", data, 64 + 32, 7)
    data[64 + 58] = 4
    data[-4:] = b"test"
    return memoryview(data).toreadonly()

seen = []
def visit(side, kind, frame, vlan, seconds, nanos, prior):
    assert isinstance(frame, memoryview) and frame.readonly
    assert (kind, bytes(frame), vlan, seconds) == (4, b"test", 7, 1)
    seen.append((side, nanos))

assert scan_views((("lan", False, block(8)), ("router", True, block(4))), visit) == 0
assert seen == [("router", 4), ("lan", 8)]
"""


def host_arch():
    if sys.platform == "linux" and sys.maxsize > 2**32:
        machine = platform.machine()
        for arch, name in MACHINES.items():
            if machine in (name, arch):
                return arch
    return None


def compile_reader(source, *, required=True, includes=()):
    """Build in isolation so an existing checkout binary can never enter a release."""
    if not host_arch():
        return None
    defaults = (sysconfig.get_path("include"), sysconfig.get_path("platinclude"))
    headers = dict.fromkeys(Path(path).resolve() for path in (*includes, *defaults))
    if not shutil.which("cc") or not any((p / "Python.h").is_file() for p in headers):
        if required:
            raise ValueError("The packet reader requires cc and Python development headers.")
        print("Missing cc or Python development headers. Building a Python-only preview.")
        return None
    return _compile(source, "cc", headers, [sys.executable])


def release_readers(source, cross_root=None):
    """A local preview can use just its own CPU. Release builds must test both."""
    host = host_arch()
    native = compile_reader(source, required=cross_root is not None)
    if cross_root is None:
        return {host: native} if native else {}
    if host is None:
        raise ValueError("Multiarchitecture builds require Linux amd64 or arm64.")
    (other,) = MACHINES.keys() - {host}
    machine = MACHINES[other]
    root = cross_root.resolve(strict=True)
    include = root / "usr/include"
    python = f"python{sys.version_info.major}.{sys.version_info.minor}"
    runner = [f"qemu-{machine}", "-L", root, root / "usr/bin" / python]
    foreign = _compile(source, f"{machine}-linux-gnu-gcc", (include / python, include), runner)
    return {host: native, other: foreign}


def _compile(source, compiler, headers, runner):
    """Compile reviewed bytes and exercise the entry point on the target interpreter."""
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(EXTENSION).name
        subprocess.run(
            [
                compiler,
                "-std=c11",
                "-O3",
                "-fPIC",
                "-shared",
                "-fvisibility=hidden",
                "-fstack-protector-strong",
                "-D_FORTIFY_SOURCE=2",
                "-Wl,-z,relro,-z,now,-z,noexecstack",
                *(f"-I{path}" for path in headers),
                "-x",
                "c",
                "-",
                "-o",
                target,
            ],
            cwd=tmp,
            input=source,
            check=True,
        )
        subprocess.run([*runner, "-IBS", "-c", SMOKE], cwd=tmp, check=True)
        return (Path(tmp) / target).read_bytes()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-I", type=Path, action="append", default=[], help="extra header directory")
    args = parser.parse_args()
    data = compile_reader((ROOT / SOURCE).read_bytes(), includes=args.I)
    if data is None:
        parser.error("Native packet reader builds require Linux amd64 or arm64.")
    target = ROOT / EXTENSION
    # Replace the file atomically, including when a lab process has a previous build mapped.
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        staged = Path(tmp) / target.name
        staged.write_bytes(data)
        staged.replace(target)
    print(f"Built {EXTENSION}")
