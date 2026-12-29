"""Check Git objects for accidental inclusion of private appliance data.

The hooks inspect the index and all outgoing snapshots, never unstaged files.
CI can inspect one committed tree, even with a shallow checkout. Report only
Git object IDs and fixed diagnostics: paths and offending text can be sensitive.
"""

import base64
import binascii
import re
import subprocess
import sys

# History through this published commit was explicitly reviewed as a unit.
# Local branches, tags and remote-tracking refs are not trust boundaries.
REVIEWED = "a0f5d3898b1211462bd1c19ac0099e55c202200d"
PUBLIC_KEY = "deploy/release-signing.pub"
PRIVATE_PATH = re.compile(
    r"(?:^|/)(?:"
    r"(?:local|private|secrets?|credentials?|backups?|snapshots?|data|tmp|\.ssh)(?:/|$)"
    r"|(?:\.env|ssh-target|admin-url|local-known-hosts|known_hosts|authorized_keys|id_(?:rsa|dsa|ecdsa|ed25519))(?:[.-].*)?$"
    r"|(?:config|settings|credentials?|secrets?|passwords?|tokens?|appliance|vessel|network|services|deployment)(?:\.local)?\.(?:json|ya?ml|toml|ini|conf|txt)$"
    r"|[^/]*\.(?:sqlite\w*|db\d*|env|dump|bak|log|pcap(?:ng)?|key|pem|pub|p12|pfx|crt|cer|der|csr|pdf|zip|tar|tgz)(?:[.-].*)?$"
    r")",
    re.IGNORECASE,
)
CREDENTIAL = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?(?:PRIVATE KEY(?: BLOCK)?|CERTIFICATE)-----"
    r"|\b(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-\S+)\s+AAAA"
    r"|\b(?:gh[opusr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16})"
    r"|(?i:\bauthorization:\s*(?:basic|bearer)\s+[a-z0-9._+/=-]{8,})"
    r"|(?i:[?&](?:token|access_token|password|api_key)=[a-z0-9._+/=-]{6,})"
    r"|(?:^|\n)(?:INSERT INTO |COPY )[`\"]?(?:administrators|acceptance|accounts|settings)\b",
)
ASSIGNMENT = re.compile(
    r"""(?i)\b(?:[\w-]+[_-])?(?:passw(?:or)?d|passphrase|secret|api[_-]?key|token|(?:private|signing)[_-]?key)"""
    r"""["']?\s*[:=]\s*(?:["']([^"'\n]+)["']|([\w.+!@/#-]{8,})(?=\s*$))""",
    re.MULTILINE,
)
URL_USER = re.compile(r"""(?i)\b[a-z][\w+.-]*://[^/\s"']+@([^/\s"']+)""")
LAN = re.compile(
    r"\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b"
    r"|https?://(?:\[f[cd][0-9a-f:]+\]|[\w.-]+\.(?:lan|local|internal|home\.arpa)\b)",
    re.IGNORECASE,
)
ONBOARD = re.compile(
    r"https?://(?:jellyfin|portal|media|onboard|morale|info)\.([\w.-]+)", re.IGNORECASE
)
MAC = re.compile(r"\b(?:[\da-f]{2}[:-]){5}[\da-f]{2}\b", re.IGNORECASE)
HARDWARE = re.compile(r"\b(?:enx|wlx)[\da-f]{12}\b", re.IGNORECASE)
SITE = re.compile(r"""(?i)\b(?:default_)?vessel(?:_name)?["']?\s*[:=]\s*["']([^"'\n]+)["']""")
DEFAULTS = {
    "libertybridge/site.py",
    "libertybridge/state.py",
    "libertybridge/ipconfig.py",
    "libertybridge/schema.sql",
}


def public_key(data):
    match = re.fullmatch(
        rb"-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=]{60})\r?\n-----END PUBLIC KEY-----\s*",
        data,
    )
    if not match:
        return False
    try:
        der = base64.b64decode(match[1], validate=True)
    except binascii.Error:
        return False
    return len(der) == 44 and der.startswith(bytes.fromhex("302a300506032b6570032100"))


def inspect_text(path, text):
    fixture = path.startswith(("tests/", "tools/test-")) or path == "tools/traffic_rules_lab.py"
    if CREDENTIAL.search(text):
        return "credential, certificate or operational SQL"
    for match in ASSIGNMENT.finditer(text):
        if match[2] and path.endswith(".py") and match[2].isidentifier():
            continue  # A variable reference.
        value = match[1] or match[2]
        if fixture and re.fullmatch(
            r"(?:incorrect|invalid|wrong|bad|[a-z]|(?:a )?(?:sample|replacement|test)[ -][\w -]*passphrase)",
            value,
            re.IGNORECASE,
        ):
            continue
        return "literal credential assignment"
    for host in URL_USER.findall(text):
        if not (fixture and re.search(r"\.(?:test|invalid|example)\b|\bexample\.", host)):
            return "URL with credentials"
    if HARDWARE.search(text):
        return "hardware-specific interface"
    for match in MAC.finditer(text):
        mac = match[0].lower().replace("-", ":")
        if mac == "00:11:22:33:44:55" or mac.startswith(("00:00:5e:00:53:", "02:00:00:")):
            continue
        if (fixture or path == "tools/browser_check.py") and mac.startswith(
            ("00:00:00:", "00:aa:00:", "01:", "02:", "ff:ff:ff:")
        ):
            continue
        return "hardware address"
    if not fixture:
        for domain in ONBOARD.findall(text):
            if not re.search(
                r"(?:^|\.)example\.(?:com|org|net)$|(?:^|\.)(?:test|invalid|example)$", domain
            ):
                return "embedded onboard service"
        for match in LAN.finditer(text):
            # Permit network ranges used for classification and example CIDRs.
            if match[0].endswith(".0") and text.startswith("/", match.end()):
                continue
            return "onboard address"
        if any(value != "Cutter Harbor Star" for value in SITE.findall(text)):
            return "installation-specific vessel name"
    if path in DEFAULTS and re.search(r"(?i)https?://|\bDEFAULT_SERVICES\s*=", text):
        return "embedded service links"
    if path == "libertybridge/ipconfig.py" and (
        not re.search(r"""(?m)^ +mode *: *str *= *["']dhcp["'] *$""", text)
        or re.search(r"""(?m)^ +(?:address|gateway|dns[12]) *: *str *= *["'][^"']""", text)
    ):
        return "review management network defaults"
    return None


def inspect_file(path, data):
    if path == PUBLIC_KEY:
        return None if public_key(data) else "invalid release public key"
    if PRIVATE_PATH.search(path) or (path.endswith(".sql") and path != "libertybridge/schema.sql"):
        return "private configuration or data path"
    if path.startswith("docs/") and path.endswith(".png") and data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None  # Screenshots still require visual review.
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        return "unreviewed binary"
    if "\0" in text:
        return "unreviewed binary"
    return inspect_text(path, text)


def git(*args):
    return subprocess.run(
        ["git", "--no-replace-objects", *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
    ).stdout


def check_tree(commit, seen):
    if commit:
        message = git("cat-file", "commit", commit).partition(b"\n\n")[2]
        if reason := inspect_text("", message.decode("utf-8")):
            return f"commit {commit[:12]} ({reason})"
        entries = git("ls-tree", "-rz", "--full-tree", commit)
    else:
        entries = git("ls-files", "--stage", "-z")
    for record in entries.split(b"\0"):
        if not record or record in seen:
            continue
        seen.add(record)
        header, name = record.split(b"\t", 1)
        mode, middle, last = header.decode("ascii").split()
        oid = last if commit else middle
        if mode not in ("100644", "100755") or (not commit and last != "0"):
            return "unsupported link, submodule or unresolved index entry"
        reason = inspect_file(name.decode("utf-8"), git("cat-file", "blob", oid))
        if reason:
            source = f"commit {commit[:12]}" if commit else "index"
            return f"{source}, blob {oid[:12]} ({reason})"
    return None


def pushed_commits(lines):
    tips = set()
    for line in lines:
        _, local, _, remote = line.split()
        if not all(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid) for oid in (local, remote)):
            raise ValueError
        if local.strip("0"):  # Ignore deletion of a remote ref.
            tips.add(local)
    if not tips:
        return []
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ValueError  # Cannot verify all unpublished ancestors.
    commits = [git("rev-parse", "--verify", tip + "^{commit}").strip().decode() for tip in tips]
    # An unrelated checkout has no reviewed boundary and must scan all ancestry.
    try:
        git("rev-parse", "--verify", "--quiet", REVIEWED + "^{commit}")
    except subprocess.CalledProcessError as error:
        if error.returncode != 1:
            raise
    else:
        commits.append("^" + REVIEWED)
    return git("rev-list", "--reverse", *commits).decode().splitlines()


def main(args):
    try:
        if args == ["--staged"]:
            commits = [None]
        elif args == ["--pre-push"]:
            commits = pushed_commits(sys.stdin)
        elif len(args) == 1 and not args[0].startswith("-"):
            commits = [
                git("rev-parse", "--verify", "--end-of-options", args[0] + "^{commit}")
                .strip()
                .decode()
            ]
        else:
            raise ValueError
        seen = set()
        for commit in commits:
            if problem := check_tree(commit, seen):
                print(
                    f"Public check blocked {problem}. Review locally before publishing.",
                    file=sys.stderr,
                )
                return 1
    except (OSError, ValueError, subprocess.CalledProcessError):
        print(
            "Public check could not verify the Git objects. Use a complete local clone.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
