"""Exercise the HTTP-only entry point entirely in memory."""

import asyncio
import os
import socket
import struct
import unittest
from unittest.mock import Mock, patch

from uvicorn import Config
from uvicorn.server import ServerState

from libertybridge import redirect
from libertybridge.redirect import app

HOST = b"192.168.40.2"
BASE = b"https://" + HOST


class RedirectTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, LB_CREW_HOST=HOST.decode()))

    async def request(self, expected, *, captive=False, **overrides):
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/",
            "client": ("10.30.4.18", 45500),
            "headers": [(b"host", HOST)],
            "query_string": b"next=https://other.example/",
            **overrides,
        }
        sent = []

        async def receive():
            self.fail("The redirector must never read a request body.")

        async def send(message):
            sent.append(message)

        await app(scope, receive, send, captive=captive)
        start, body = sent
        self.assertEqual(start["type"], "http.response.start")
        self.assertEqual(start["status"], expected)
        headers = dict(start["headers"])
        self.assertEqual(headers[b"cache-control"], b"no-store")
        self.assertEqual(headers[b"content-length"], b"0")
        self.assertNotIn(b"set-cookie", headers)
        self.assertEqual(body, {"type": "http.response.body", "body": b""})
        if expected != 302:
            self.assertNotIn(b"location", headers)
        if captive:
            self.assertEqual(headers[b"connection"], b"close")
        return headers

    async def test_only_external_tcp_http_is_diverted(self):
        sock = Mock()
        sock.getsockname.return_value = (HOST.decode(), 80)
        for address, port, expected in (
            ("203.0.113.11", 80, True),
            ("203.0.113.11", 443, False),
            (HOST.decode(), 80, False),
            ("10.0.0.1", 80, False),
            ("127.0.0.1", 80, False),
            ("169.254.10.10", 80, False),
            ("224.0.0.1", 80, False),
        ):
            sock.getsockopt.return_value = struct.pack(
                "=HH4s8x", socket.AF_INET, socket.htons(port), socket.inet_aton(address)
            )
            self.assertIs(redirect._diverted(sock), expected)
            sock.getsockopt.assert_called_with(socket.SOL_IP, 80, 16)
        sock.getsockopt.return_value = b"short"
        self.assertFalse(redirect._diverted(sock))
        sock.getsockopt.side_effect = OSError
        self.assertFalse(redirect._diverted(sock))
        self.assertFalse(redirect._diverted(None))

    async def test_diversion_is_per_connection_and_never_client_selectable(self):
        with patch("uvicorn.run") as run:
            redirect.main()
        options = run.call_args.kwargs
        self.assertFalse(
            options["proxy_headers"] or options["access_log"] or options["server_header"]
        )
        config = Config(app, **options, log_config=None)
        state = ServerState()
        for address, diverted in (("203.0.113.11", True), (HOST.decode(), False)):
            sock = Mock()
            sock.getsockname.return_value = (HOST.decode(), 80)
            sock.getpeername.return_value = ("10.10.1.2", 12345)
            sock.getsockopt.return_value = struct.pack(
                "=HH4s8x", socket.AF_INET, socket.htons(80), socket.inet_aton(address)
            )
            transport = Mock()
            transport.get_extra_info.return_value = sock
            protocol = options["http"](config, state, {})
            protocol.connection_made(transport)
            protocol.data_received(
                b"GET /admin HTTP/1.1\r\nHost: probe.example\r\nX-Forwarded-Host: "
                + HOST
                + b"\r\n\r\n"
            )
            await asyncio.gather(*state.tasks)
            response = b"".join(call.args[0] for call in transport.write.call_args_list)
            self.assertTrue(response.startswith(b"HTTP/1.1 302"))
            destination = BASE + (b"/" if diverted else b"/admin")
            self.assertIn(b"location: " + destination + b"\r\n", response.lower())
            self.assertEqual(b"connection: close\r\n" in response.lower(), diverted)
            self.assertNotIn(b"probe.example", response)
            protocol.connection_lost(None)

    async def test_diverted_probes_have_one_destination_and_never_accept_data(self):
        for value in (b"probe.example", b"PROBE.EXAMPLE.:80", b"203.0.113.11", HOST):
            headers = await self.request(
                302, captive=True, method="HEAD", path="/operator", headers=[(b"host", value)]
            )
            self.assertEqual(headers[b"location"], BASE + b"/")
        for value in (b"", b"a@b", b"bad..host", b"-invalid", b"host:81", b"a" * 64, b"\xff"):
            await self.request(400, captive=True, headers=[(b"host", value)])
        host = (b"host", b"probe.example")
        await self.request(400, captive=True, headers=[host, host])
        await self.request(400, captive=True, headers=[host, (b"content-length", b"1")])
        await self.request(405, captive=True, headers=[host], method="POST")
        await self.request(403, captive=True, headers=[host], client=("203.0.113.6", 9001))

    async def test_crew_and_operator_destinations_are_fixed(self):
        for path in ("/", "/login", "/administer", "/operator/extra", "//other.example/"):
            with self.subTest(path=path):
                self.assertEqual((await self.request(302, path=path))[b"location"], BASE + b"/")
        for path in ("/operator", "/admin", "/admin/", "/admin/people"):
            with self.subTest(path=path):
                headers = await self.request(302, path=path, method="HEAD")
                self.assertEqual(headers[b"location"], BASE + b"/admin")

    async def test_explicit_http_port_allowed_and_proxy_headers_ignored(self):
        headers = await self.request(
            302,
            headers=[
                (b"Host", HOST + b":80"),
                (b"content-length", b"0"),
                (b"x-forwarded-host", b"other.example"),
                (b"x-forwarded-proto", b"http"),
            ],
        )
        self.assertEqual(headers[b"location"], BASE + b"/")

    async def test_direct_dns_names_use_only_the_configured_https_address(self):
        for name in (
            b"portal",
            b"CREW.Example.:80",
            b"xn--bcher-kva.example",
            HOST + b".other.example",
            b".".join([b"a" * 63] * 3 + [b"b" * 61]),
        ):
            with self.subTest(name=name):
                fields = [(b"host", name), (b"x-forwarded-host", b"elsewhere.example")]
                response = await self.request(302, path="//other.example/", headers=fields)
                self.assertEqual(response[b"location"], BASE + b"/")
                response = await self.request(302, method="HEAD", path="/admin", headers=fields)
                self.assertEqual(response[b"location"], BASE + b"/admin")
        alias = (b"host", b"portal.example")
        await self.request(405, method="POST", headers=[alias])
        await self.request(400, headers=[alias, (b"transfer-encoding", b"chunked")])
        await self.request(403, headers=[alias], client=("203.0.113.5", 1000))

    async def test_missing_duplicate_malformed_or_other_ip_host_rejected(self):
        for values in (
            [],
            [HOST, HOST],
            [HOST, b"other.example"],
            [b"portal.example", b"portal.example"],
            [HOST + b":443"],
            [b"portal.example:443"],
            [b"portal..example"],
            [b"portal.example.."],
            [b"a" * 64 + b".example"],
            [b".".join([b"a" * 63] * 4)],
            [b"crew@portal.example"],
            [b"\xff"],
            [b"localhost"],
            [b"127.1"],
            [b"0x7f000001"],
            [b"[::1]"],
            [b"10.10.10.10"],
            [HOST + b" "],
        ):
            with self.subTest(values=values):
                await self.request(400, headers=[(b"host", value) for value in values])

    async def test_only_direct_lan_peers(self):
        for peer in (None, ("127.0.0.1", 1000), ("203.0.113.5", 1000), ("::1", 1000)):
            with self.subTest(peer=peer):
                await self.request(
                    403,
                    client=peer,
                    headers=[(b"host", HOST), (b"x-forwarded-for", b"10.1.1.1")],
                )

    async def test_reject_submissions_and_body_framing(self):
        for method in ("POST", "PUT", "OPTIONS", "TRACE", "CONNECT"):
            headers = await self.request(405, method=method, path="/operator")
            self.assertEqual(headers[b"allow"], b"GET, HEAD")
        for field in ((b"content-length", b"1"), (b"transfer-encoding", b"chunked")):
            await self.request(400, headers=[(b"host", HOST), field])

    async def test_invalid_configuration_fails_closed(self):
        for host in ("", "gateway.invalid", "127.0.0.1", "203.0.113.5", "10.0.0.1:80"):
            with self.subTest(host=host), patch.dict(os.environ, LB_CREW_HOST=host):
                await self.request(503)

    async def test_address_is_selected_by_deployment(self):
        with patch.dict(os.environ, LB_CREW_HOST="172.20.10.5"):
            await self.request(400)
            for name in (b"172.20.10.5", b"portal.example"):
                headers = await self.request(302, headers=[(b"host", name)])
                self.assertEqual(headers[b"location"], b"https://172.20.10.5/")

    async def test_lifespan_and_websocket(self):
        events = iter(({"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}))
        sent = []

        async def receive():
            return next(events)

        async def send(message):
            sent.append(message)

        await app({"type": "lifespan"}, receive, send)
        self.assertEqual(
            [message["type"] for message in sent],
            ["lifespan.startup.complete", "lifespan.shutdown.complete"],
        )
        await app({"type": "websocket"}, receive, send)
        self.assertEqual(sent[-1], {"type": "websocket.close", "code": 1008})
