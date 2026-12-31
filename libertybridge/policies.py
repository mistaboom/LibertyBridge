"""Vessel-wide alert policies. These settings never change forwarding or quotas."""

import json
from urllib.parse import urlsplit

from . import catalog_build, domain_names, policy_domains, policy_feeds, state
from .identity import Problem, check, text
from .policy_thresholds import DEFAULT_THRESHOLD_KIB, MAX_THRESHOLD_KIB

MAX_POLICIES = 16
MAX_LISTS = 8
MAX_NAME = 60
MAX_SOURCE_NAME = 80


def blank():
    return dict(
        id="",
        revision="",
        enabled=True,
        name="",
        rule="all",
        minimum=2,
        threshold_kib=DEFAULT_THRESHOLD_KIB,
        urls="",
        manual="",
        exceptions="",
        coverage=None,
    )


def initialize(db):
    # Only migrations can add defaults to an existing installation.
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='alert_policies'"
    ).fetchone():
        return
    db.execute("""CREATE TABLE alert_policies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        revision INTEGER NOT NULL DEFAULT 1,
        settings TEXT NOT NULL
    )""")
    for seed in catalog_build.defaults()["policies"]:
        _store(db, _starter(seed))


def _starter(seed):
    return dict(
        blank(),
        name=seed["name"],
        enabled=seed["enabled"],
        urls=_selected_urls(seed["sources"]),
        threshold_kib=seed.get("threshold_kib", DEFAULT_THRESHOLD_KIB),
        exceptions="\n".join(seed.get("exceptions", [])),
    )


def migrate_defaults(db, version):
    """Extend only the unchanged starter set. Keep local monitoring choices intact."""
    seeds = catalog_build.defaults()["policies"]
    previous = [_settings(_starter(seed)) for seed in seeds if seed["introduced"] < version]
    if [_settings(item) for item in read(db)] != previous:
        return
    for seed in seeds:
        if seed["introduced"] == version:
            _store(db, _starter(seed))


def _selected_urls(keys):
    sources = catalog_build.defaults()["sources"]
    return "\n".join(sources[key]["url"] for key in keys)


def migrate_lists(db):
    """Convert exactly the checked sources. Invalidate forms open before the upgrade."""
    for item in read(db):
        if "known" not in item and "threshold_kib" in item:
            continue
        previous = _selected_urls(item.pop("known", []))
        item["urls"] = "\n".join(part for part in (previous, item["urls"]) if part)
        item.setdefault("threshold_kib", DEFAULT_THRESHOLD_KIB)
        _store(db, item)


def _settings(item):
    return {k: item[k] for k in blank() if k not in ("id", "revision", "coverage")}


def _store(db, item):
    payload = json.dumps(_settings(item))
    if item["id"]:
        db.execute(
            "UPDATE alert_policies SET revision=revision+1,settings=? WHERE id=?",
            (payload, item["id"]),
        )
    else:
        db.execute("INSERT INTO alert_policies(settings) VALUES(?)", (payload,))


def revision(db):
    return tuple(
        tuple(row) for row in db.execute("SELECT id,revision FROM alert_policies ORDER BY id")
    )


def read(db):
    return [
        dict(
            json.loads(row["settings"]),
            id=str(row["id"]),
            revision=str(row["revision"]),
            coverage=None,
        )
        for row in db.execute("SELECT * FROM alert_policies ORDER BY id")
    ]


def draft(form):
    fields = ("id", "revision", "name", "rule", "minimum", "urls", "manual", "exceptions")
    return dict(
        {key: form.get(key, "") for key in fields},
        threshold_kib=form.get("threshold_kib", str(DEFAULT_THRESHOLD_KIB)),
        enabled=form.get("enabled") == "yes",
        coverage=None,
    )


def _domains(value, label):
    result = set()
    suffixes = domain_names._public()
    for i, line in enumerate(value.splitlines(), 1):
        if not line.strip():
            continue
        name = policy_domains._name(line.strip().encode())
        check(
            name and catalog_build._eligible(name, suffixes),
            f"{label}, line {i} needs a registrable domain like example.org. "
            "Shared services, subdomains and wildcard rules are excluded.",
        )
        result.add(name.decode("ascii"))
        check(len(result) <= 500, f"Enter at most 500 {label.lower()}.")
    return "\n".join(sorted(result))


def _urls(value):
    urls = []
    for i, line in enumerate(value.splitlines(), 1):
        if not line.strip():
            continue
        try:
            url = policy_feeds.validate_url(line.strip())
        except ValueError as exc:
            raise Problem(
                f"List address on line {i} needs a public HTTPS link without credentials, "
                "a query or a fragment."
            ) from exc
        check(url not in urls, "Each list can only be counted once.")
        urls.append(url)
        check(len(urls) <= MAX_LISTS, f"Use up to {MAX_LISTS} lists per policy.")
    return "\n".join(urls)


def validate(form, *, preview=False):
    item = draft(form)
    item["name"] = text(item["name"], "policy name", MAX_NAME, optional=preview)
    check(item["rule"] in ("all", "any", "minimum"), "Choose a matching rule.")
    check(
        not any(key.startswith("known_") for key in form),
        "The blocklist editor changed. Reload policies before saving.",
        409,
    )
    value = item["threshold_kib"].strip()
    check(
        0 < len(value) <= len(str(MAX_THRESHOLD_KIB))
        and value.isascii()
        and value.isdecimal()
        and 1 <= int(value) <= MAX_THRESHOLD_KIB,
        f"Enter a whole download threshold between 1 and {MAX_THRESHOLD_KIB:,} KiB.",
    )
    item["threshold_kib"] = int(value)
    item["urls"] = _urls(item["urls"])
    item["manual"] = _domains(item["manual"], "Manual domains")
    item["exceptions"] = _domains(item["exceptions"], "Exceptions")
    size = len(item["urls"].splitlines()) + bool(item["manual"])
    check(
        1 <= size <= MAX_LISTS,
        f"Choose between 1 and {MAX_LISTS} lists. Manual domains count as one list.",
    )
    minimum = item["minimum"]
    if item["rule"] == "minimum":
        check(
            minimum in {str(n) for n in range(1, size + 1)},
            f"Choose a minimum between 1 and {size}, the number of selected lists.",
        )
    item["minimum"] = int(minimum) if item["rule"] == "minimum" else 2
    return item


def sources(item):
    """Return display names and addresses in the same order as the editor."""
    # Keep familiar labels in existing alerts. Only URLs saved on this policy vote.
    labels = {s["url"]: s["name"] for s in catalog_build.defaults()["sources"].values()}
    for n, url in enumerate(item["urls"].splitlines(), 1):
        host = urlsplit(url).hostname
        yield labels.get(url, f"List {n} · {host}")[:MAX_SOURCE_NAME], url


def list_urls(items):
    return sorted({url for item in items for url in item["urls"].splitlines()})


def request(items, preview=()):
    """The restricted updater only receives list URLs, never test domains or activity."""
    urls = list_urls(items)
    check(
        len(urls) <= policy_feeds.MAX_URLS,
        f"Use at most {policy_feeds.MAX_URLS} different list addresses.",
    )
    try:
        policy_feeds.request(urls, preview=preview)
    except FileNotFoundError:
        # Standalone development/preview copies have no systemd feed worker.
        return False
    except (OSError, ValueError) as exc:
        raise Problem(
            "Could not queue the list refresh. Check the catalog service and try again."
        ) from exc
    return True


def change(db, operator, form):
    items = read(db)
    key = form.get("id", "")
    if key:
        current = next((p for p in items if p["id"] == key), None)
        check(
            current and current["revision"] == form.get("revision"),
            "This policy changed or was removed. Reload the page and review it again.",
            409,
        )
    others = [item for item in items if item["id"] != key]
    deleting = form.get("action") == "delete"
    if deleting:
        check(key and form.get("confirm") == "yes", "Confirm policy deletion.")
        updated = others
    else:
        check(form.get("action") == "save", "Choose a policy action.")
        item = validate(form)
        check(len(others) < MAX_POLICIES, f"Use up to {MAX_POLICIES} policies.")
        check(
            all(p["name"].casefold() != item["name"].casefold() for p in others),
            "That policy name is already in use.",
        )
        updated = [*others, item]

    if list_urls(items) or list_urls(updated):
        request(updated)
    if deleting:
        db.execute("DELETE FROM alert_policies WHERE id=?", (key,))
    else:
        _store(db, item)
    state.audit(
        db,
        operator,
        "Deleted an alert policy"
        if deleting
        else "Edited an alert policy"
        if key
        else "Created an alert policy",
    )
