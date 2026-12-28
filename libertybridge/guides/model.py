"""Shared structure for device and app instructions served by the appliance."""

from dataclasses import dataclass

SCOPES = {
    "network": "This network",
    "metered": "Metered networks",
    "device": "All networks",
    "app": "App setting",
    "temporary": "Temporary",
    "check": "Quick check",
}


@dataclass(frozen=True)
class Topic:
    title: str
    scope: str
    steps: tuple[str, ...]
    note: str = ""
    warning: str = ""


@dataclass(frozen=True)
class Guide:
    key: str
    label: str
    lead: str
    topics: tuple[Topic, ...]
    ashore: str
    sources: tuple[tuple[str, str], ...] = ()
    expanded: int = 1
