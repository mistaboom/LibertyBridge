"""Optional Linux CPU placement for an existing pool of inspection readers.

The default leaves scheduling to Linux. Explicit "spread" partitions the
allowed cores among multiple readers, keeping SMT siblings together. It never
changes the number of rings, fanout membership, or supervisor affinity.
"""

import logging
import os
from pathlib import Path

PLACEMENTS = ("scheduler", "spread")
_CPUS = Path("/sys/devices/system/cpu")
_CGROUP = Path("/sys/fs/cgroup")
_MEMBERSHIP = Path("/proc/self/cgroup")
_LOG = logging.getLogger(__name__)


def _enough_quota(count):
    """Respect visible cgroup v2 bandwidth limits in addition to the CPU mask."""
    for line in _MEMBERSHIP.read_text().splitlines():
        if not line.startswith("0::/"):
            continue
        parts = Path(line[3:]).parts[1:]
        # A cgroup namespace can hide ancestors of the mounted hierarchy.
        if ".." in parts:
            parts = ()
        group = _CGROUP
        for part in ("", *parts):
            group /= part
            try:
                quota, period = (group / "cpu.max").read_text().split()
            except FileNotFoundError:
                continue
            if quota != "max" and int(quota) < count * int(period):
                return False
    return True


def _capacities(cores):
    # Use one comparable measure across the whole machine. Reported capacity
    # is preferable to a maximum clock. Never sample instantaneous frequency.
    for field in ("cpu_capacity", "acpi_cppc/highest_perf", "cpufreq/cpuinfo_max_freq"):
        try:
            values = [int((_CPUS / f"cpu{min(core)}" / field).read_text()) for core in cores]
        except (ValueError, OSError):
            continue
        if all(value > 0 for value in values):
            return values
    return [1] * len(cores)


def _masks(allowed, count):
    # Linux emits the same canonical sibling list for every thread of a
    # core. Only add CPUs actually allowed in this service's cpuset.
    siblings = {}
    for cpu in sorted(allowed):
        topology = _CPUS / f"cpu{cpu}" / "topology"
        key = (topology / "thread_siblings_list").read_text().strip()
        if not key:
            return ()
        siblings.setdefault(key, set()).add(cpu)
    cores = list(siblings.values())
    if len(cores) < count:
        return ()
    # Distribute the highest-capacity cores first, then give spare cores
    # to the least provisioned group. The scheduler can migrate within it.
    capacities = _capacities(cores)
    groups = [set() for _ in range(count)]
    totals = [0] * count
    for core, capacity in sorted(zip(cores, capacities), key=lambda item: -item[1]):
        index = totals.index(min(totals))
        groups[index].update(core)
        totals[index] += capacity
    return tuple(tuple(sorted(group)) for group in groups)


def spread(pids):
    """Apply disjoint masks to new children before fanout starts.

    Return the applied masks in reader order, or an empty tuple for inherited
    scheduling. Missing topology, insufficient capacity, or a denied operation
    must not prevent inspection. Never set affinity on the calling process.
    """
    count = len(pids)
    if count < 2:
        return ()
    if len(set(pids)) != count or any(pid <= 0 or pid == os.getpid() for pid in pids):
        raise ValueError("Expected distinct child PIDs")
    changed = []
    try:
        allowed = os.sched_getaffinity(0)
        if len(allowed) >= count and _enough_quota(count):
            masks = _masks(allowed, count)
            if masks:
                for pid, mask in zip(pids, masks, strict=True):
                    if os.sched_getaffinity(pid) != allowed:
                        raise OSError("Reader CPU mask changed")
                    os.sched_setaffinity(pid, mask)
                    changed.append(pid)
                    if os.sched_getaffinity(pid) != set(mask):
                        raise OSError("CPU availability changed")
                return masks
    except (AttributeError, OSError, ValueError):
        for pid in changed:
            try:
                os.sched_setaffinity(pid, allowed)
            except OSError:
                _LOG.warning("Could not restore a reader's original CPU mask")
    _LOG.warning("Cannot spread inspection readers across available cores")
    return ()
