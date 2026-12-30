"""Round-trip editable decimal data amounts without display rounding or separators."""

import re
from decimal import Decimal

from .billing import GB, TB
from .identity import check
from .state import volume


def capacity(value, unit):
    check(
        unit in ("GB", "TB") and re.fullmatch(r"[0-9]{1,7}([.][0-9]{1,6})?", value),
        "Enter a positive data amount in GB or TB.",
    )
    amount = int(Decimal(value) * (GB if unit == "GB" else TB))
    check(0 < amount <= 1_000_000 * TB, "Data amount is out of range.")
    return amount


def gb_input(amount):
    return format(Decimal(amount) / GB, "f")


def capacity_input(amount):
    # Prefer whole TB, or TB when the GB value would exceed the form's seven digits.
    if amount % TB == 0 or amount >= 10_000_000 * GB:
        return {"amount": format(Decimal(amount) / TB, "f"), "unit": "TB"}
    return {"amount": gb_input(amount), "unit": "GB"}


def warning_volume(amount, warning):
    """Show both sides to 0.001 GB when a rapid threshold needs that precision."""
    if warning.kind == "rapid" and warning.limit >= GB and warning.limit % (GB // 100):
        return f"{Decimal(amount) / GB:,.3f} GB"
    return volume(amount)
