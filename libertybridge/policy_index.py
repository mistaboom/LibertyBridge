"""Shared offline matcher for policy previews, domain checks and observed transfers."""

import json
from functools import lru_cache
from heapq import merge
from struct import Struct

from . import catalog, policies, policy_feeds
from . import policy_domains as domains
from .identity import check

_ENTRY = Struct(f"{policy_feeds.WIDTH}s")


def _contains(data, key):
    lo, hi = 0, len(data) // _ENTRY.size
    while lo < hi:
        mid = (lo + hi) // 2
        value = _ENTRY.unpack_from(data, mid * _ENTRY.size)[0]
        if value == key:
            return True
        if value < key:
            lo = mid + 1
        else:
            hi = mid
    return False


@lru_cache(maxsize=32)
def _votes(indexes):
    """Merge sorted lists once per edition, without materializing a huge union."""
    if len(indexes) == 1:
        return 0, len(indexes[0]) // _ENTRY.size
    sizes = [0] * (len(indexes) + 1)
    last = None
    votes = 0
    for row in merge(*(_ENTRY.iter_unpack(data) for data in indexes)):
        if row != last:
            if votes:
                sizes[votes] += 1
            votes = 0
            last = row
        votes += 1
    if votes:
        sizes[votes] += 1
    return tuple(sizes)


def _digests(value):
    return frozenset(domains._digest(name.encode("ascii")) for name in value.splitlines())


class Rule:
    def __init__(self, item, directory=catalog.DIRECTORY):
        self.item = item
        self.exceptions = _digests(item["exceptions"])
        self.sources = []
        self.indexes = []
        self.fallback = None
        self.message = ""
        for name, url in policies.sources(item):
            feed = policy_feeds.read(url, directory)
            data = feed["data"]
            self.sources.append(
                dict(
                    name=name,
                    updated=feed["updated"],
                    failed=feed["failed"],
                    count=len(data) // _ENTRY.size if data else None,
                )
            )
            self.indexes.append(data)
        if item["manual"]:
            data = b"".join(sorted(_digests(item["manual"])))
            self.sources.append(
                dict(
                    name="Manual domains",
                    manual=True,
                    updated=None,
                    failed=False,
                    count=len(data) // _ENTRY.size,
                )
            )
            self.indexes.append(data)
        self.total = len(self.sources)
        self.required = {"any": 1, "all": self.total, "minimum": item["minimum"]}[item["rule"]]
        self.ready = sum(bool(data) for data in self.indexes)
        if self.ready < 2 and self.required == self.total == 2:
            # A combined index cannot provide votes for a single source or a union.
            self.fallback = catalog.saved_pair(item["urls"].splitlines(), directory)
        if self.fallback:
            self.labels = [source["name"] for source in self.sources]
            self.message = (
                "Using a saved match from both lists until individual copies are available."
            )
        elif self.ready < self.required:
            self.message = "Waiting for list downloads. This rule needs more available lists before it can trigger."
        elif self.ready < self.total:
            self.message = (
                "Coverage uses available lists. The required number of matches stays the same."
            )
        elif any(s["failed"] for s in self.sources):
            self.message = "A refresh failed. Using the last working copy."

    def coverage(self):
        result = dict(count=None, any=None, all=None, message=self.message, sources=self.sources)
        if self.fallback:
            pair, data, count = self.fallback
            count -= sum(
                domains._find(data, name.encode()) == pair
                for name in self.item["exceptions"].splitlines()
            )
            result.update(count=count, all=count)
        elif self.ready:
            sizes = list(_votes(tuple(self.indexes)))
            for key in self.exceptions:
                n = sum(_contains(data, key) for data in self.indexes)
                if n:
                    sizes[n] -= 1
            result.update(
                any=sum(sizes),
                all=sizes[-1] if self.ready == self.total else None,
                count=sum(sizes[self.required :]) if self.ready >= self.required else None,
            )
        return result

    def hits(self, name, key, cache):
        if self.fallback:
            pair, data, _ = self.fallback
            return self.labels if domains._find(data, name) == pair else []
        hits = []
        for source, data in zip(self.sources, self.indexes):
            if not data:
                continue
            idx = id(data)
            if idx not in cache:
                cache[idx] = _contains(data, key)
            if cache[idx]:
                hits.append(source["name"])
        return hits


def _candidates(host):
    name = domains._name(host)
    if not name:
        return []
    suffixes = domains._suffixes(name)
    return suffixes if domains._SHARED.isdisjoint(suffixes) else []


class Index:
    """Load immutable source snapshots off the packet path. Only enabled policies run."""

    def __init__(self, items, directory=catalog.DIRECTORY):
        self.directory = directory
        self.refresh(items)

    def refresh(self, items):
        self.rules = [Rule(p, self.directory) for p in items if p["enabled"]]

    def match(self, host):
        for name in _candidates(host):
            cache, matches = {}, []
            key = domains._digest(name)
            for rule in self.rules:
                if key in rule.exceptions:
                    continue
                labels = rule.hits(name, key, cache)
                if len(labels) >= rule.required:
                    threshold = rule.item.get("threshold_kib", policies.DEFAULT_THRESHOLD_KIB)
                    if (
                        type(threshold) is not int
                        or not 1 <= threshold <= policies.MAX_THRESHOLD_KIB
                    ):
                        continue
                    item = dict(name=rule.item["name"], lists=labels, total=rule.total)
                    # Default snapshots retain their historical JSON and grouping keys.
                    if threshold != policies.DEFAULT_THRESHOLD_KIB:
                        item["threshold_kib"] = threshold
                    matches.append(item)
            if matches:
                return json.dumps(matches, ensure_ascii=False, separators=(",", ":")), name.decode(
                    "ascii"
                )
        return "unknown", ""


def test(items, domain, directory=catalog.DIRECTORY):
    host = domain.encode()
    check(domains._name(host), "Enter a domain without a URL, port or path.")
    results = []
    for item in items:
        rule = Rule(item, directory)
        labels, excluded = [], False
        for name in _candidates(host):
            key = domains._digest(name)
            labels = rule.hits(name, key, {})
            excluded = key in rule.exceptions
            if labels or excluded:
                break
        results.append(
            dict(
                name=item["name"],
                enabled=item["enabled"],
                lists=labels,
                total=rule.total,
                matched=len(labels) >= rule.required and not excluded,
                excluded=excluded,
                message=rule.message,
            )
        )
    return results
