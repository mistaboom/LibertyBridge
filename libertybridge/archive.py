"""Agreement exports and self-contained, credential-free patrol archives."""

import csv
import hashlib
import io
import json
import sqlite3
import tempfile
import unicodedata
import zipfile
from contextlib import closing
from pathlib import Path

from . import __version__, state
from .agreements import render_pdf

_RECORDS = """
    SELECT a.patrol, s.account, s.version, t.vessel, a.record_username AS username, s.signed_name AS full_name,
           a.record_status AS account_status, s.accepted_at, s.method,
           a.approved_at, a.approved_by, s.signature, s.document, t.body
      FROM signed_agreements AS s
      JOIN account_records AS a ON a.id = s.account
      JOIN terms AS t ON t.version = s.version
"""

_COLUMNS = (
    "patrol",
    "account",
    "version",
    "vessel",
    "username",
    "full_name",
    "account_status",
    "accepted_at",
    "method",
    "approved_at",
    "approved_by",
)


def _cell(value):
    """Keep each field on one line and neutralize spreadsheet formula prefixes."""
    if not isinstance(value, str):
        return value
    text = "".join(c if c.isprintable() else " " for c in value).strip()
    if unicodedata.normalize("NFKC", text).lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _agreements(db, archive, patrol=None):
    """Share document selection, naming and hash generation across both exports."""
    index = io.StringIO(newline="")
    writer = csv.writer(index, quoting=csv.QUOTE_ALL)
    writer.writerow(("filename", *_COLUMNS, "text_sha256", "pdf_sha256"))
    count = 0
    hashes = {}
    query = _RECORDS + (" WHERE a.patrol=:patrol" if patrol is not None else "")
    for row in db.execute(query + " ORDER BY s.account, s.version", {"patrol": patrol}):
        directory = "agreements" if patrol is not None else f"patrol-{row['patrol']:04d}"
        name = f"{directory}/account-{row['account']:06d}-v{row['version']:04d}.pdf"
        # Preserve the exact saved copy. Reconstruct uncached signatures
        # from their original terms without updating the live database.
        pdf = row["document"] or render_pdf(row["vessel"], row["version"], row["body"], dict(row))
        if not pdf.startswith(b"%PDF-") or not pdf.rstrip().endswith(b"%%EOF"):
            raise ValueError("A stored agreement PDF is incomplete.")
        archive.writestr(name, pdf)
        count += 1
        hashes[name] = hashlib.sha256(pdf).hexdigest()
        writer.writerow(
            (name, *(_cell(row[key]) for key in _COLUMNS), state.digest(row["body"]), hashes[name])
        )
    content = index.getvalue().encode("utf-8")
    archive.writestr("index.csv", content)
    hashes["index.csv"] = hashlib.sha256(content).hexdigest()
    return count, hashes


def export_zip(db, target) -> int:
    """Write signed PDFs and index.csv to an open binary sink. Return the PDF count.

    The caller owns the read transaction and the output stream. The ZIP contains
    personal information and should be stored in a restricted location.
    """
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        count, _ = _agreements(db, archive)
    return count


# Create a fresh analysis database. Copying the live file and deleting rows
# would risk disclosing credentials, free pages and unrelated patrol archives.
# Each destination table doubles as an explicit allowlist of source columns.
_FORMAT = 3
_CURRENT = "EXISTS (SELECT 1 FROM settings WHERE patrol=:patrol)"
_MEMBERS = "SELECT id FROM accounts WHERE patrol=:patrol"
_TABLES = {
    "settings": (
        """id INTEGER PRIMARY KEY, vessel TEXT, plan TEXT, patrol INTEGER,
           services TEXT, ipconfig TEXT, patrol_started TEXT""",
        "patrol=:patrol",
    ),
    "policy": ("id INTEGER PRIMARY KEY, category TEXT, address TEXT, label TEXT", _CURRENT),
    "people": (
        """id INTEGER PRIMARY KEY, first_name TEXT, middle_name TEXT, last_name TEXT,
           full_name TEXT, name_key TEXT, is_sample INTEGER""",
        "id IN (SELECT record_person FROM account_records WHERE patrol=:patrol)",
    ),
    "accounts": (
        """id INTEGER PRIMARY KEY, patrol INTEGER, person INTEGER REFERENCES people,
           username TEXT, first_name TEXT, middle_name TEXT, last_name TEXT, full_name TEXT,
           name_key TEXT, created TEXT, status TEXT, approved_by TEXT, approved_at TEXT,
           quota_mode TEXT, custom_bytes INTEGER, is_sample INTEGER""",
        "patrol=:patrol",
    ),
    "devices": (
        """id INTEGER PRIMARY KEY, account INTEGER REFERENCES accounts,
           name TEXT, last_login TEXT, paused INTEGER, revoked INTEGER""",
        f"account IN ({_MEMBERS})",
    ),
    "usage": (
        """person INTEGER REFERENCES people, device INTEGER REFERENCES devices, stamp TEXT,
           uploaded INTEGER, downloaded INTEGER, PRIMARY KEY(person, device, stamp)""",
        # A person may return on another patrol. Scope by device registration.
        f"device IN (SELECT id FROM devices WHERE account IN ({_MEMBERS}))",
    ),
    "service_usage": (
        """person INTEGER, device INTEGER, stamp TEXT, service TEXT,
           uploaded INTEGER, downloaded INTEGER, PRIMARY KEY(person, device, stamp, service),
           FOREIGN KEY(person,device,stamp) REFERENCES usage(person,device,stamp)""",
        f"device IN (SELECT id FROM devices WHERE account IN ({_MEMBERS}))",
    ),
    "traffic_hours": (
        """patrol INTEGER, window TEXT, stamp TEXT, category TEXT, service TEXT,
           uploaded INTEGER, downloaded INTEGER, PRIMARY KEY(patrol,window,category,service)""",
        "patrol=:patrol",
    ),
    "infrastructure_usage": (
        "stamp TEXT PRIMARY KEY, uploaded INTEGER, downloaded INTEGER",
        "stamp IN (SELECT stamp FROM infrastructure_patrols WHERE patrol=:patrol)",
    ),
    "terms": (
        "version INTEGER PRIMARY KEY, vessel TEXT, body TEXT, published TEXT",
        f"""version IN (SELECT version FROM acceptance WHERE account IN ({_MEMBERS}))
            OR (version=(SELECT max(version) FROM terms) AND {_CURRENT})""",
    ),
    "acceptance": (
        """account INTEGER REFERENCES accounts, version INTEGER REFERENCES terms,
           accepted_at TEXT, method TEXT, signature TEXT, PRIMARY KEY(account, version)""",
        f"account IN ({_MEMBERS})",
    ),
    "audit": (
        "id INTEGER PRIMARY KEY, stamp TEXT, actor TEXT, event TEXT, patrol INTEGER",
        "patrol=:patrol",
    ),
}


def _analysis_database(db, path, patrol):
    counts = {}
    with closing(sqlite3.connect(path)) as snapshot:
        snapshot.execute("PRAGMA foreign_keys=ON")
        snapshot.execute(f"PRAGMA user_version={_FORMAT}")
        with snapshot:
            for table, (schema, scope) in _TABLES.items():
                snapshot.execute(f"CREATE TABLE {table} ({schema})")
                fields = [row[1] for row in snapshot.execute(f"PRAGMA table_info({table})")]
                source = table
                if table == "accounts":
                    source = "account_records"
                    fields = [
                        f"record_{key}" if key in ("person", "username", "status") else key
                        for key in fields
                    ]
                rows = db.execute(
                    f"SELECT {','.join(fields)} FROM {source} WHERE {scope}", {"patrol": patrol}
                )
                placeholders = ",".join("?" for _ in fields)
                inserted = snapshot.executemany(
                    f"INSERT INTO {table} VALUES ({placeholders})", rows
                )
                counts[table] = inserted.rowcount
        if (
            snapshot.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
            or snapshot.execute("PRAGMA foreign_key_check").fetchone()
        ):
            raise RuntimeError("Patrol database verification failed.")
    return counts


def _verify(target, manifest, hashes):
    """Re-read every member including its ZIP CRC before allowing a patrol to close."""
    with zipfile.ZipFile(target) as archive:
        names = archive.namelist()
        if (
            sorted(names) != sorted([*hashes, "manifest.json"])
            or archive.read("manifest.json") != manifest
        ):
            raise RuntimeError("Patrol archive contents changed.")
        for name, expected in hashes.items():
            with archive.open(name) as member:
                if hashlib.file_digest(member, "sha256").hexdigest() != expected:
                    raise RuntimeError("Patrol archive checksum failed.")


def build_patrol(db, target, patrol, label, closed_at, operator) -> int:
    """Build and verify a complete ZIP inside the caller's transaction.

    The caller supplies a seekable binary read/write sink, private to this
    operation until it succeeds. Leave the verified archive rewound for storage.
    """
    if type(patrol) is not int:
        raise ValueError("Choose a patrol before exporting.")
    if not db.in_transaction:
        raise ValueError("Export requires a consistent database transaction.")
    settings = db.execute("SELECT patrol, patrol_started FROM settings WHERE id=1").fetchone()
    legacy = settings["patrol"] != patrol
    target.seek(0)
    target.truncate()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        count, hashes = _agreements(db, archive, patrol)
        # A disk-backed snapshot allows streaming large usage histories into the ZIP.
        with tempfile.TemporaryDirectory(prefix="libertybridge-export-") as directory:
            path = Path(directory) / "patrol.sqlite3"
            counts = _analysis_database(db, path, patrol)
            if count != counts["acceptance"]:
                raise RuntimeError("A signed agreement is missing from the patrol archive.")
            with path.open("rb") as source:
                hashes[path.name] = hashlib.file_digest(source, "sha256").hexdigest()
            archive.write(path, path.name)
        notes = [
            "Offline analysis copy. Authentication data is excluded.",
            "Join index.csv to acceptance by account and version to locate signed PDFs.",
            "Usage is in bytes for devices registered to this patrol.",
            "Infrastructure bytes are separate. Only readings tied to this patrol are included.",
        ]
        if legacy:
            notes.append(
                "Reconstructed from older records. Original status, patrol start, settings, "
                "policies and unscoped audit events are unavailable."
            )
        manifest = json.dumps(
            {
                "format": "LibertyBridge patrol",
                "schema_version": _FORMAT,
                "app_version": __version__,
                "source_schema_version": db.execute("PRAGMA user_version").fetchone()[0],
                "label": label,
                "patrol_id": patrol,
                "legacy": legacy,
                "started_at": None if legacy else settings["patrol_started"],
                "closed_at": closed_at,
                "operator": operator,
                "exported_at": state.now(),
                "counts": counts,
                "sha256": hashes,
                "notes": notes,
            },
            indent=2,
            ensure_ascii=False,
        ).encode("utf-8")
        archive.writestr("manifest.json", manifest)
    _verify(target, manifest, hashes)
    target.seek(0)
    return count
