"""Observe the bridge's upstream path without credentials, packet access or a ledger."""

import json
import logging
import math
import os
import signal
import socket
import ssl
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from http.client import HTTPException, HTTPResponse, RemoteDisconnected
from itertools import cycle
from threading import Event
from urllib.parse import urlsplit

from . import upstream, worker_files
from .public_https import InterfaceUnavailable, PublicHTTPS, validate_url
from .upstream import TIMEOUT

DEFAULT_TARGETS = (
    "https://connectivitycheck.gstatic.com/generate_204 https://cp.cloudflare.com/generate_204"
)
# Keep one known-good address per target in memory. Renew long-lived sockets
# periodically, leaving a bounded grace period for a resolver interruption.
RECHECK = 10 * 60
MAX_AGE = 30 * 60
LOOKUP_SECONDS = TIMEOUT - 1.5


class Deadline(Exception):
    """A single budget for connection attempts, TLS and reading the response."""


class LookupPending(Exception):
    """The previous name lookup is still running, so this check cannot start one."""


class LookupTimeout(Exception):
    """A name lookup exceeded the available time for this check."""


class LookupDeadline(Exception):
    """The overall check alarm fired while waiting for DNS. No retry is possible."""


def _expired(*_):
    raise Deadline


class Resolver:
    """libc lookups can outlive a socket deadline. Keep at most one in flight."""

    def __init__(self, pool):
        self.pool = pool
        self.pending = None

    def __call__(self, *args, **kwargs):
        if self.pending is not None and not self.pending.done():
            raise LookupPending
        self.pending = self.pool.submit(socket.getaddrinfo, *args, **kwargs)
        try:
            return self.pending.result(timeout=LOOKUP_SECONDS)
        except TimeoutError:
            raise LookupTimeout from None
        except Deadline:
            raise LookupDeadline from None


class _ProbeResponse(HTTPResponse):
    """Notice even a partial HTTPS reply on a reused connection."""

    def __init__(self, client, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.client = client

    def begin(self):
        # On a fresh socket the TCP handshake already proved a response. On a
        # keepalive, look for new bytes without consuming the HTTP status line.
        if not self.client.peer_replied and self.fp.peek(1):
            self.client.peer_replied = True
        super().begin()


class Target:
    def __init__(self, url, interface, context, resolver):
        self.path = url.path
        self.client = PublicHTTPS(
            url.hostname, interface=interface, context=context, resolver=resolver, timeout=TIMEOUT
        )
        self.client.response_class = partial(_ProbeResponse, self.client)
        self.saved = None
        self.resolved = 0
        self.attempt = None

    def _request(self):
        # A keepalive has no new lookup. Every fresh connection timestamps the
        # transport only after resolution, including a saved-address retry.
        self.attempt = math.ceil(time.time()) if self.client.sock is not None else None
        self.client.request("GET", self.path, headers={"Cache-Control": "no-cache"})
        with self.client.getresponse() as response:
            # Never follow redirects, display response text or download a login page.
            if response.status != 204 or response.chunked:
                return "response"
            response.read(1)
            return "ok"

    def _regular(self):
        reused = self.client.sock is not None
        try:
            try:
                result = self._request()
            except (RemoteDisconnected, ConnectionResetError, BrokenPipeError):
                # Some servers close idle sockets between consecutive rounds.
                if not reused or self.client.peer_replied:
                    raise
                self.client.close()
                reused = False
                result = self._request()
        except LookupPending:
            return "dns_pending"
        except LookupTimeout:
            return "dns_timeout"
        except socket.gaierror as error:
            # Respect an explicit negative answer, including local filtering.
            if error.errno in (socket.EAI_NONAME, socket.EAI_NODATA):
                self.saved = None
            return "dns"
        if result == "ok" and not reused:
            self.saved = self.client.endpoint
            self.resolved = time.monotonic()
        return result

    def check(self):
        resolver = self.client.resolver

        def resolve(*args, **kwargs):
            answers = (
                [self.saved] if saved_check else (resolver or socket.getaddrinfo)(*args, **kwargs)
            )
            self.attempt = math.ceil(time.time())
            return answers

        self.attempt = None
        # A prior handshake says nothing about this check over a keepalive.
        self.client.peer_replied = False
        self.client.resolver = resolve
        started = time.monotonic()
        saved_check = False
        result = "network"
        try:
            signal.alarm(TIMEOUT)
            if self.saved and started - self.resolved >= RECHECK:
                self.client.close()
                if started - self.resolved >= MAX_AGE:
                    self.saved = None
            result = self._regular()
            now = time.monotonic()
            if (
                result in ("dns", "dns_timeout", "dns_pending")
                and self.saved
                and now - self.resolved < MAX_AGE
                and now - started < TIMEOUT - 1
            ):
                # Use only the previously verified public peer. PublicHTTPS
                # still validates it, binds the interface and verifies the
                # original TLS name. No second DNS service or extra deadline.
                self.client.close()
                saved_check = True
                result = self._request()
                if result == "ok":
                    result = "dns_ok"
        except LookupDeadline:
            result = "dns_timeout"
        except InterfaceUnavailable:
            result = "interface"
        except ssl.SSLError:
            result = "tls"
        except (OSError, Deadline) as error:
            if self.client.peer_replied or isinstance(error, ConnectionError):
                result = "peer_reply"
            else:
                result = "dns_network" if saved_check else "network"
        except HTTPException:
            result = "response"
        except ValueError:
            result = "destination"
        finally:
            signal.alarm(0)
            self.client.resolver = resolver
            if result in ("destination", "tls", "response"):
                self.saved = None
            # Retry the system resolver on the next turn even after dns_ok.
            if result != "ok":
                self.client.close()
        return result


def settings(env):
    interface = env["LB_INTERFACE"]
    interval = int(env.get("LB_UPSTREAM_INTERVAL", "5"))
    urls = [
        urlsplit(validate_url(url))
        for url in env.get("LB_UPSTREAM_TARGETS", DEFAULT_TARGETS).split()
    ]
    if (
        not interface
        or len(interface.encode()) > 15
        or not upstream.MIN_INTERVAL <= interval <= upstream.MAX_INTERVAL
    ):
        raise ValueError
    if not 2 <= len(urls) <= 4 or len({url.hostname for url in urls}) != len(urls):
        raise ValueError
    return interface, interval, urls


class Availability:
    """Measured spans in the trailing day. Keep gaps out of both totals."""

    def __init__(self):
        self.spans = deque()
        self.seconds = [0, 0]  # Offline, online

    @classmethod
    def restore(cls, now):
        """Recover measured seconds only. Never carry a check or a streak across a restart."""
        path = upstream.ARCHIVE.with_name("availability.json")
        try:
            # At most 86,400 disjoint, whole-second spans, usually just a few.
            data = json.loads(worker_files.read(path, 3 * 1024 * 1024))
            checked = data["checked"]
            if (
                type(data["version"]) is not int
                or data["version"] != 1
                or type(checked) is not int
                or not isinstance(data["spans"], list)
                or len(data["spans"]) > 86400
            ):
                raise ValueError
            window = cls()
            if checked > now or checked <= now - 86400:
                return window
            previous = max(0, checked - 86400)
            for left, right, online in data["spans"]:
                if not (
                    type(left) is int
                    and type(right) is int
                    and type(online) is bool
                    and previous <= left < right <= checked
                ):
                    raise ValueError
                window.observe(right, left, online=online)
                previous = right
            window.observe(now)  # Discard time that aged out while stopped.
            return window
        except FileNotFoundError:
            return cls()
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            logging.warning("Cannot restore time online. Starting a new measurement.")
            return cls()

    def save(self, checked):
        """Keep the private rolling window separate from the public report and credit evidence."""
        payload = dict(version=1, checked=checked, spans=list(self.spans))
        try:
            worker_files.publish(
                upstream.ARCHIVE.with_name("availability.json"),
                json.dumps(payload, separators=(",", ":")).encode("ascii"),
                mode=0o600,
            )
        except OSError:
            logging.warning("Cannot save time online. Continuing live checks.")

    def observe(self, now, start=None, *, online=False):
        cutoff = now - 86400
        while self.spans and self.spans[0][0] < cutoff:
            left, right, status = self.spans.popleft()
            self.seconds[status] -= min(right, cutoff) - left
            if right > cutoff:
                self.spans.appendleft((cutoff, right, status))
        if start is not None:
            # The third transport failure confirms the earlier part of a run.
            left = max(cutoff, start, self.spans[-1][1] if self.spans else 0)
            if left < now:
                self.seconds[online] += now - left
                if self.spans and self.spans[-1][1:] == (left, online):
                    left = self.spans.pop()[0]
                self.spans.append((left, now, online))
        return self.seconds[1], self.seconds[0]


class Monitor:
    """Consume one check at a time, rotating strictly across distinct hosts."""

    def __init__(self, interval, history=(), *, targets=2):
        self.interval = interval
        self.history = history
        self.targets = targets
        # A fourth configured destination may still be working after three failures.
        self.required = max(3, targets)
        self.availability = Availability()
        self._reset()

    def _reset(self):
        self.started = 0
        self.counts = Counter()
        self.causes = Counter()
        self.recent = deque(maxlen=3 * self.targets)
        self.samples = deque(maxlen=upstream.SAMPLE_LIMIT)
        self.checked = self.last_ok = self.successes = 0
        self.first = self.failures = self.transport = 0
        self.attempt = None
        self.before_transport = ()
        self.state = "checking"

    def observe(self, now, result, *, attempt=None):
        if now <= self.checked or (
            self.availability.spans and self.availability.spans[-1][1] > now
        ):
            self.availability = Availability()
        if self.checked and not upstream.continuous(self.checked, now, self.interval):
            # Never extend a failure streak through missing samples or a clock step.
            self._reset()
        if self.history and self.history[0].last >= now:
            self.history = tuple(i for i in self.history if i.last < now)
        if attempt is not None and not (
            type(attempt) is int
            and now - TIMEOUT <= attempt <= now + 1
            and attempt > self.checked
            and (not self.history or attempt > self.history[0].last)
        ):
            # A clock change during the request cannot retroactively add evidence.
            self._reset()
            attempt = None
        previous = self.checked
        self.checked = now
        self.started = self.started or now
        self.counts[result] += 1
        check = (now, result)
        self.recent.append(check)
        self.samples.append(check)
        if result == "ok":
            self.last_ok = now
            self.causes.clear()
            self.failures = self.transport = 0
            self.successes += 1
            if self.successes >= 2:
                self.state = "online"
            elif self.state != "online":
                self.state = "checking"
        else:
            self.successes = 0
            if result in upstream.TRANSPORT:
                if not self.transport:
                    self.before_transport = self.history
                    self.attempt = attempt
                elif attempt is None:
                    self.attempt = None
                self.transport += 1
            else:
                if self.transport >= self.required:
                    # End the review window on its last transport failure.
                    # A DNS-only or inconclusive check cannot extend it.
                    self.causes.clear()
                    self.failures = 0
                    self.state = "unknown"
                self.transport = 0
            self.causes[result] += 1
            if not self.failures:
                self.first = now
            self.failures += 1
            if self.transport == self.required and self.failures > self.required:
                # Split a mixed run only once the whole rotation qualifies.
                # Preserve any preceding inconclusive incident at its old bounds.
                self.first = self.recent[-self.required][0]
                self.failures = self.required
                self.causes = Counter(r for _, r in list(self.recent)[-self.required :])
            if self.failures >= 3:
                # Multiple consecutive transport failures are stronger evidence.
                # DNS errors, redirects and certificate problems stay inconclusive.
                if self.transport >= 6:
                    self.state = "unreachable"
                elif self.transport >= self.required:
                    self.state = "suspected"
                elif all(r == "dns_ok" for _, r in list(self.recent)[-3:]):
                    self.state = "dns"
                else:
                    self.state = "unknown"
                entry = upstream.Incident(
                    self.first,
                    now,
                    self.failures,
                    self.state,
                    result,
                    dict(self.causes),
                    self.attempt if self.transport >= self.required else None,
                )
                older = self.history[1:] if self.failures > 3 else self.history
                if self.transport == self.required:
                    older = self.before_transport
                self.history = (entry, *older[: upstream.LIMIT - 1])
        # With one filtered service, an alternating success and failure would
        # otherwise leave a cold start Checking or an older session Online forever.
        if self.failures < self.targets and len(self.recent) == self.recent.maxlen:
            recent = [r for _, r in self.recent]
            replies = [recent[i :: self.targets].count("ok") for i in range(self.targets)]
            if 0 in replies and 3 in replies:
                self.state = "dns" if set(recent) <= {"ok", "dns_ok"} else "partial"
        # A verified saved-address response proves connectivity even if DNS failed.
        # Isolated failures and inconclusive results don't establish downtime.
        online = result in ("ok", "dns_ok")
        start = previous if previous and online else None
        if self.transport >= self.required:
            start = self.attempt or self.first
        up, down = self.availability.observe(now, start, online=online)
        return upstream.Report(
            now,
            self.last_ok,
            self.interval,
            self.state,
            result,
            self.history,
            self.started,
            dict(self.counts),
            tuple(self.samples),
            up,
            down,
        )


def _archive(report):
    try:
        worker_files.publish(upstream.ARCHIVE, report.encode(archive=True), mode=0o600)
    except OSError:
        logging.warning("Cannot save upstream history. Continuing live checks.")


def run(stop, interval, targets):
    # Restore the display independently of the evidence needed for automatic credits.
    monitor = Monitor(interval, upstream.read(upstream.ARCHIVE).history, targets=len(targets))
    monitor.availability = Availability.restore(int(time.time()))
    checkpoint = time.monotonic()
    saved = 0
    pending = None
    for target in cycle(targets):
        if stop.is_set():
            break
        started = time.monotonic()
        result = target.check()
        previous, history = monitor.state, monitor.history
        report = monitor.observe(int(time.time()), result, attempt=target.attempt)
        # The portal can read only this public, address-free runtime snapshot.
        worker_files.publish(upstream.CURRENT, report.encode(), mode=0o644)
        if report.history != history:
            pending = report
        if pending and (previous != monitor.state or started - saved >= 60):
            _archive(pending)
            pending = None
            saved = started
        if started - checkpoint >= 300:
            monitor.availability.save(report.checked)
            checkpoint = started
        stop.wait(max(0, started + interval - time.monotonic()))
    if pending:
        _archive(pending)
    if monitor.checked:
        monitor.availability.save(monitor.checked)


def main():
    try:
        interface, interval, urls = settings(os.environ)
    except (KeyError, ValueError):
        raise SystemExit(
            "Check the upstream interval, HTTPS destinations and bridge interface."
        ) from None
    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGALRM, _expired)
    context = ssl.create_default_context()
    with ThreadPoolExecutor(max_workers=1) as pool:
        resolver = Resolver(pool)
        targets = [Target(url, interface, context, resolver) for url in urls]
        try:
            run(stop, interval, targets)
        finally:
            for target in targets:
                target.client.close()


if __name__ == "__main__":
    main()
