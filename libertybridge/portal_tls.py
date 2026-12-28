"""Local, IP-scoped TLS issuance. Run only from the privileged provisioning unit."""

import json
import os
import shutil
import ssl
import subprocess
import tempfile
from pathlib import Path

from .portal import interface_address, require_address

BASE = Path("/etc/libertybridge-crew")
RENEW_BEFORE = 60 * 86400
OPENSSL = "/usr/bin/openssl"


def openssl(*args, check=True):
    return subprocess.run([OPENSSL, *args], check=check, capture_output=True, timeout=30)


def authority(base, address):
    """Each private address has its own issuer. Never silently replace a lost key."""
    ca = base / address
    if not ca.exists():
        with tempfile.TemporaryDirectory(dir=base) as folder:
            staged = Path(folder) / "issuer"
            staged.mkdir(mode=0o700)
            openssl(
                "req",
                "-new",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-noenc",
                "-days",
                "3650",
                "-sha256",
                "-subj",
                f"/CN=LibertyBridge {address} CA",
                "-keyout",
                staged / "root.key",
                "-out",
                staged / "root.crt",
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-addext",
                "subjectKeyIdentifier=hash",
                "-addext",
                f"nameConstraints=critical,permitted;IP:{address}/255.255.255.255,"
                "permitted;DNS:libertybridge.invalid",
            )
            staged.rename(ca)
    if (
        not (ca / "root.key").is_file()
        or openssl(
            "x509", "-in", ca / "root.crt", "-noout", "-checkend", str(365 * 86400), check=False
        ).returncode
    ):
        raise RuntimeError("Check the signing key and issuer expiry before continuing.")
    return ca


def valid(directory, ca, address):
    cert = directory / "tls.crt"
    try:
        if (directory / "portal.env").read_text() != f"LB_CREW_HOST={address}\n":
            return False
        if (directory / "root.crt").read_bytes() != (ca / "root.crt").read_bytes():
            return False
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, directory / "tls.key")
    except OSError:
        return False
    return (
        openssl(
            "x509", "-in", cert, "-noout", "-checkend", str(RENEW_BEFORE), check=False
        ).returncode
        == 0
        and openssl(
            "verify",
            "-purpose",
            "sslserver",
            "-verify_ip",
            address,
            "-CAfile",
            ca / "root.crt",
            cert,
            check=False,
        ).returncode
        == 0
    )


def issue(directory, ca, address):
    with tempfile.TemporaryDirectory(dir=directory) as folder:
        csr = Path(folder) / "request"
        extensions = Path(folder) / "extensions"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
            f"subjectAltName=IP:{address}\n"
        )
        openssl(
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-noenc",
            "-subj",
            "/O=LibertyBridge",
            "-keyout",
            directory / "tls.key",
            "-out",
            csr,
        )
        openssl(
            "x509",
            "-req",
            "-sha256",
            "-days",
            "365",
            "-in",
            csr,
            "-extfile",
            extensions,
            "-CA",
            ca / "root.crt",
            "-CAkey",
            ca / "root.key",
            "-out",
            directory / "tls.crt",
        )
    shutil.copyfile(ca / "root.crt", directory / "root.crt")
    (directory / "portal.env").write_text(f"LB_CREW_HOST={address}\n")
    if not valid(directory, ca, address):
        raise RuntimeError("Could not verify the new TLS identity.")


def provision(base, address):
    """Publish a matched key, certificate and bind address in a single rename."""
    require_address(address)
    current = base / "current"
    previous = current.readlink() if current.is_symlink() else None
    ca = authority(base, address)
    if valid(current, ca, address):
        return False
    bundle = Path(tempfile.mkdtemp(prefix="bundle-", dir=base))
    try:
        issue(bundle, ca, address)
        with tempfile.TemporaryDirectory(dir=base) as folder:
            link = Path(folder) / "next"
            link.symlink_to(bundle.name)
            link.replace(current)
    except Exception:
        shutil.rmtree(bundle)
        raise
    if previous and previous.parent == Path(".") and previous.name.startswith("bundle-"):
        shutil.rmtree(base / previous)
    return True


def main():
    os.umask(0o077)
    interfaces = json.loads(
        subprocess.check_output(
            ["/usr/bin/ip", "-j", "-4", "addr", "show", "scope", "global"], timeout=10
        )
    )
    address = interface_address(interfaces, os.environ["LB_INTERFACE"])
    if provision(BASE, address):
        print(f"Provisioned the LAN portal for https://{address}/")
        # On first boot the listeners still have pending start jobs. Avoid replacing those.
        service = "libertybridge-crew.service"
        if subprocess.run(["systemctl", "is-active", "--quiet", service]).returncode == 0:
            subprocess.run(["systemctl", "--no-block", "try-restart", service], check=True)


if __name__ == "__main__":
    main()
