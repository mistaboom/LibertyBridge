"""Shared download limits for policy settings, transfers and alert snapshots."""

import json

DEFAULT_THRESHOLD_KIB = 64
MAX_THRESHOLD_KIB = 1_048_576


def required_bytes(item):
    return item.get("threshold_kib", DEFAULT_THRESHOLD_KIB) * 1024


def qualified(items, received):
    """Preserve catalog order and keep all policies tied at the same threshold."""
    return json.dumps(
        [item for item in items if required_bytes(item) <= received],
        ensure_ascii=False,
        separators=(",", ":"),
    )
