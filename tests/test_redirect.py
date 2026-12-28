"""Exercise the HTTP-only entry point entirely in memory."""

import os
import unittest
from unittest.mock import patch

from libertybridge.redirect import app

HOST = b"192.168.40.2"
BASE = b"https://" + HOST


class RedirectTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, LB_CREW_HOST=HOST.decode()))

    async def request(self, expected, **overrides):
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

        await app(scope, receive, send)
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
        return headers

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

    async def test_missing_duplicate_or_alternate_host_rejected(self):
        for values in (
            [],
            [HOST, HOST],
            [HOST, b"other.example"],
            [HOST + b":443"],
            [HOST + b".other.example"],
            [b"other.example"],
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
            headers = await self.request(302, headers=[(b"host", b"172.20.10.5")])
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
