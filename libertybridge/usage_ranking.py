"""Rank current crew using the balances already computed for the directory."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Ranking:
    rows: tuple[dict, ...]
    used: int
    unlimited_only: bool
    opened: bool


def report(members, ranking=None):
    """Filter the current patrol without changing directory order or vessel totals."""
    unlimited_only = ranking == "unlimited"
    selected = (
        member
        for member in members
        if member["status"] in ("active", "suspended")
        and not member["is_sample"]
        and (not unlimited_only or member["balance"]["limit"] is None)
    )
    # Compare integer bytes even when two amounts round to the same GB.
    rows = tuple(sorted(selected, key=lambda m: (-m["balance"]["used"], m["username"], m["id"])))
    return Ranking(
        rows,
        sum(m["balance"]["used"] for m in rows),
        unlimited_only,
        ranking in ("all", "unlimited"),
    )
