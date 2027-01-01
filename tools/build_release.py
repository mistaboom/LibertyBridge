"""Build a reproducible release from reviewed, tracked product files only."""

import argparse
import base64
import gzip
import hashlib
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from libertybridge import __version__, release
from tools import build_packet_reader, check_public

ROOT = Path(__file__).resolve().parents[1]
PIN = "deploy/release-signing.pub"
PRODUCT = re.compile(
    r"libertybridge/(?:(?:guides/)?[a-z_][a-z0-9_]*\.py|schema\.sql|policy_defaults\.json"
    r"|templates/[\w-]+\.html|static/[\w-]+\.(?:js|css|svg))"
    r"|deploy/(?:apply-release\.sh|enable-monitor\.sh|install(?:-updater)?\.sh|setup\.sh"
    r"|libertybridge|bridge/ports|tls/configure-lan\.sh|release-signing\.pub"
    r"|libertybridge-catalog\.path|policy-requests\.conf"
    r"|libertybridge(?:-[a-z-]+@?)?\.(?:service|socket|timer))",
    re.ASCII,
)


def _add(archive, name, data):
    item = tarfile.TarInfo(name)
    item.mode = 0o755 if data.startswith(b"#!") else 0o644
    item.size = len(data)
    archive.addfile(item, io.BytesIO(data))


def bundle(root, names, *, packet_readers=None):
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as stream:
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name in sorted(names):
                if not PRODUCT.fullmatch(name):
                    continue
                path = root / name
                if path.is_symlink() or not path.is_file():
                    raise ValueError("Release inputs must be regular files.")
                data = path.read_bytes()
                if check_public.inspect_file(name, data):
                    raise ValueError("Release input failed the publication checks.")
                _add(archive, name, data)
            for arch, data in sorted((packet_readers or {}).items()):
                _add(archive, build_packet_reader.PACKAGED[arch], data)
    return buffer.getvalue()


def product_payload(*, signed, cross_root=None):
    paths = ("deploy", "libertybridge", "native")
    check_public.git("diff", "--quiet", "HEAD", "--", *paths)
    names = check_public.git("ls-files", "-z", *paths).decode().split("\0")
    source = build_packet_reader.SOURCE
    if source not in names or (ROOT / source).is_symlink():
        raise ValueError("Missing tracked packet reader source.")
    if any(name and name != source and not PRODUCT.fullmatch(name) for name in names):
        raise ValueError("Review unrecognized product paths before publishing.")
    # Compile only the reviewed Git blob. Neither local headers in the native
    # directory nor a locally built extension are release inputs.
    data = check_public.git("cat-file", "blob", f"HEAD:{source}")
    if check_public.inspect_file(source, data):
        raise ValueError("Packet reader source failed the publication checks.")
    if signed and cross_root is None:
        raise ValueError("Signed releases require both architectures. Supply --cross-root.")
    readers = build_packet_reader.release_readers(data, cross_root)
    if cross_root is not None and readers.keys() != build_packet_reader.PACKAGED.keys():
        raise ValueError("Missing native reader for a release architecture.")
    return bundle(ROOT, names, packet_readers=readers)


def sign(info, private):
    with tempfile.NamedTemporaryFile() as fields:
        fields.write(release.canonical(info))
        fields.flush()
        signature = subprocess.check_output(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin", "-in", fields.name],
            input=private,
            stderr=subprocess.DEVNULL,
        )
    return release.canonical(dict(release=info, signature=base64.b64encode(signature).decode()))


def build(output, tag, *, cross_root=None, key_stdin=False):
    if tag and tag != "v" + __version__:
        raise ValueError("Release tag and application version must match.")
    release.version_tuple(__version__)
    private = os.environ.pop("RELEASE_SIGNING_KEY", "").encode()
    if key_stdin:
        # Keep the signing key out of the container environment and its metadata.
        private = sys.stdin.buffer.read().strip()
    if tag and not private:
        raise ValueError("Configure the release signing key before publishing.")
    payload = product_payload(signed=bool(tag), cross_root=cross_root)
    key = (ROOT / PIN).read_bytes()
    fields = dict(
        format=1,
        repository=release.REPOSITORY,
        version=__version__,
        commit=check_public.git("rev-parse", "HEAD").decode().strip(),
        sha256=hashlib.sha256(payload).hexdigest(),
        size=len(payload),
    )
    output.mkdir(parents=True, exist_ok=False)
    (output / release.BUNDLE).write_bytes(payload)
    template = (ROOT / "libertybridge/release.py").read_text()
    source = template.replace('BOOTSTRAP_KEY = b""', f"BOOTSTRAP_KEY = {key!r}")
    if source == template:
        raise ValueError("Missing bootstrap verification key.")
    compile(source, release.INSTALLER, "exec")
    (output / release.INSTALLER).write_text(source)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        release.stage(stage, fields, key, output)
        for required in (
            "deploy/setup.sh",
            "deploy/apply-release.sh",
            "deploy/install-updater.sh",
            "deploy/libertybridge-interfaces.service",
            "deploy/libertybridge-network@.service",
            "deploy/libertybridge-shutdown.service",
            "deploy/libertybridge-upstream.service",
            "libertybridge/upstream_probe.py",
            "libertybridge/upstream.py",
            "libertybridge/outage_usage.py",
            "libertybridge/outage_credits.py",
            "libertybridge/boot_guard.py",
            "libertybridge/ethernet.py",
            "libertybridge/interfaces.py",
            "libertybridge/schema.sql",
            "libertybridge/policy_defaults.json",
            "libertybridge/update_service.py",
            "deploy/libertybridge-catalog.path",
            "deploy/policy-requests.conf",
            "deploy/libertybridge-update.socket",
            "deploy/libertybridge-update@.service",
            *(build_packet_reader.PACKAGED.values() if cross_root else ()),
        ):
            if not (stage / required).is_file():
                raise ValueError("Missing release input.")
    if tag:
        manifest = sign(fields, private)
        release.verify(manifest, key)
        (output / release.MANIFEST).write_bytes(manifest)
    print(f"Validated LibertyBridge {__version__} ({fields['size']} bytes)")


def check_tag(tag):
    if tag != "v" + __version__:
        raise ValueError("Release tag and application version must match.")
    for other in check_public.git("tag", "-l", "v*").decode().splitlines():
        if other != tag and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", other):
            if release.version_tuple(other[1:]) >= release.version_tuple(__version__):
                raise ValueError("Stable releases must increase in version.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--check-tag")
    parser.add_argument("--cross-root", type=Path, help="foreign CPython headers and runtime")
    parser.add_argument("--key-stdin", action="store_true", help="read signing key from stdin")
    parser.add_argument("--tag", help="sign and publish only for a matching stable tag")
    args = parser.parse_args()
    if args.key_stdin and not args.tag:
        parser.error("--key-stdin requires --tag")
    if args.check_tag:
        check_tag(args.check_tag)
    elif args.output:
        build(args.output, args.tag, cross_root=args.cross_root, key_stdin=args.key_stdin)
    else:
        parser.error("Specify a new output directory.")
