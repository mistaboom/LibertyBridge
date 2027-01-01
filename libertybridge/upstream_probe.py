"""Observe the bridge's upstream path without credentials, packet access or a ledger."""

import logging
import os
import signal
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException, RemoteDisconnected
from itertools import cycle
from threading import Event
from urllib.parse import urlsplit

from . import upstream, worker_files
from .public_https import InterfaceUnavailable, PublicHTTPS, validate_url
from .upstream import TIMEOUT

DEFAULT_TARGETS = (
    "https://connectivitycheck.gstatic.com/generate_204 https://cp.cloudflare.com/generate_204"
)


class Deadline(Exception):
    """A single budget for connection attempts, TLS and reading the response."""


def _expired(*_):
    raise Deadline


class Resolver:
    """libc lookups can outlive a socket deadline. Keep at most one in flight."""

    def __init__(self, pool):
        self.pool = pool
        self.pending = None

    def __call__(self, *args, **kwargs):
        if self.pending is not None and not self.pending.done():
            raise socket.gaierror
        self.pending = self.pool.submit(socket.getaddrinfo, *args, **kwargs)
        try:
            return self.pending.result(timeout=TIMEOUT - 1)
        except (TimeoutError, Deadline):
            raise socket.gaierror from None


class Target:
    def __init__(self, url, interface, context, resolver):
        self.path = url.path
        self.client = PublicHTTPS(
            url.hostname, interface=interface, context=context, resolver=resolver, timeout=TIMEOUT
        )

    def _request(self):
        self.client.request("GET", self.path, headers={"Cache-Control": "no-cache"})
        with self.client.getresponse() as response:
            # Never follow redirects, display response text or download a login page.
            if response.status != 204 or response.chunked:
                return "response"
            response.read(1)
            return "ok"

    def check(self):
        reused = self.client.sock is not None
        result = "network"
        try:
            signal.alarm(TIMEOUT)
            try:
                result = self._request()
            except (RemoteDisconnected, ConnectionResetError, BrokenPipeError):
                # Some servers close idle sockets between consecutive rounds.
                if not reused:
                    raise
                self.client.close()
                result = self._request()
        except socket.gaierror:
            result = "dns"
        except InterfaceUnavailable:
            result = "interface"
        except ssl.SSLError:
            result = "tls"
        except (OSError, Deadline):
            result = "network"
        except HTTPException:
            result = "response"
        except ValueError:
            result = "destination"
        finally:
            signal.alarm(0)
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


class Monitor:
    """Consume one check at a time, rotating strictly across distinct hosts."""

    def __init__(self, interval, history=()):
        self.interval = interval
        self.history = history
        self._reset()

    def _reset(self):
        self.checked = self.last_ok = self.successes = 0
        self.first = self.failures = self.transport = 0
        self.state = "checking"

    def observe(self, now, result):
        if self.checked and (
            now == self.checked or upstream.stale(now, self.checked, self.interval)
        ):
            # Never extend a failure streak through missing samples or a clock step.
            self._reset()
        if self.history and self.history[0].last >= now:
            self.history = tuple(i for i in self.history if i.last < now)
        self.checked = now
        if result == "ok":
            self.last_ok = now
            self.failures = self.transport = 0
            self.successes += 1
            if self.successes >= 2:
                self.state = "online"
            elif self.state != "online":
                self.state = "checking"
        else:
            self.successes = 0
            if not self.failures:
                self.first = now
            self.failures += 1
            self.transport = self.transport + 1 if result == "network" else 0
            if self.failures >= 3:
                # Multiple consecutive transport failures are stronger evidence.
                # DNS errors, redirects and certificate problems stay inconclusive.
                if self.transport >= 6:
                    self.state = "unreachable"
                elif self.transport >= 3:
                    self.state = "suspected"
                else:
                    self.state = "unknown"
                entry = upstream.Incident(self.first, now, self.failures, self.state, result)
                previous = self.history[1:] if self.failures > 3 else self.history
                self.history = (entry, *previous[: upstream.LIMIT - 1])
        return upstream.Report(now, self.last_ok, self.interval, self.state, result, self.history)


def _archive(data):
    try:
        worker_files.publish(upstream.ARCHIVE, data, mode=0o600)
    except OSError:
        logging.warning("Cannot save upstream history. Continuing live checks.")


def run(stop, interval, targets):
    # Only completed evidence survives restarts. A new run requires fresh checks.
    monitor = Monitor(interval, upstream.read(upstream.ARCHIVE).history)
    saved = 0
    pending = None
    for target in cycle(targets):
        if stop.is_set():
            break
        started = time.monotonic()
        result = target.check()
        previous = monitor.state
        report = monitor.observe(int(time.time()), result)
        data = report.encode()
        # The portal can read only this public, address-free runtime snapshot.
        worker_files.publish(upstream.CURRENT, data, mode=0o644)
        if monitor.failures >= 3:
            pending = data
        if pending and (previous != monitor.state or started - saved >= 60):
            _archive(pending)
            pending = None
            saved = started
        stop.wait(max(0, started + interval - time.monotonic()))
    if pending:
        _archive(pending)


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
