"""Offline probes. No sockets, certificates or captured traffic."""

import ssl
import unittest

from libertybridge import classify


def request(host: bytes) -> bytes:
    return b"GET / HTTP/1.1\r\nHost: " + host + b"\r\n\r\n"


def client_hello(name: str, version: ssl.TLSVersion) -> bytes:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = context.maximum_version = version
    output = ssl.MemoryBIO()
    client = context.wrap_bio(ssl.MemoryBIO(), output, server_hostname=name)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        return output.read()
    raise AssertionError("Handshake unexpectedly completed without a peer")


def vector(data, width=2):
    return len(data).to_bytes(width, "big") + data


def hello(extensions):
    """Minimal framing to exercise invalid and ambiguous extension data."""
    fields = b"\x03\x03" + bytes(32) + b"\0\0\x02\x13\x01\x01\0"
    return b"\x16\x03\x03" + vector(b"\x01" + vector(fields + vector(extensions), 3))


class ServiceTests(unittest.TestCase):
    def test_public_labels_and_host_matches(self):
        self.assertEqual(classify.LABELS["unknown"], "Unclassified")
        for host, key in (
            (b"instagram.com", "instagram"),
            (b"graph.FACEBOOK.com", "facebook"),
            (b"web.whatsapp.com:443", "whatsapp"),
            (b"whatsapp.net", "whatsapp"),
            (b"m.youtube.com.", "youtube"),
            (b"www.netflix.com:80", "netflix"),
        ):
            with self.subTest(host=host):
                self.assertIn(key, classify.LABELS)
                self.assertEqual(classify.service(request(host)), key)

    def test_service_catalog_requires_an_exact_label_boundary(self):
        for suffix, key in classify._DOMAINS.items():
            with self.subTest(service=key):
                self.assertEqual(classify.service(request(b"test." + suffix)), key)
                self.assertEqual(classify.service(request(suffix + b".example")), "unknown")

    def test_http_uses_only_first_request_host(self):
        first = b"POST /facebook.com HTTP/1.1\r\nhOsT:\tyoutube.com\r\nContent-Length: 0\r\n\r\n"
        self.assertEqual(classify.service(first + request(b"netflix.com")), "youtube")
        self.assertEqual(classify.service(request(b"example.org") + first), "unknown")
        self.assertEqual(classify.service(request(b"youtube.com") + bytes(20000)), "youtube")

    def test_ambiguous_or_invalid_http(self):
        for payload in (
            b"GET / HTTP/1.1\r\nHost: facebook.com\r\n",
            b"GET /facebook.com HTTP/1.1\r\n\r\n",
            b"GET http://example.org/ HTTP/1.1\r\nHost: facebook.com\r\n\r\n",
            b"CONNECT facebook.com:443 HTTP/1.1\r\nHost: facebook.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : youtube.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nX-Test: netflix.com\r\n\r\n",
            request(b"facebook.com\r\nHOST: facebook.com"),
            request(b"youtube.com\r\nHost: netflix.com"),
            request(b"youtube.com\r\n Host: facebook.com"),
            request(b"youtube.com\r\nX: " + b"x" * 8192),
            request(b"youtube.com\nHost: facebook.com"),
            request(b"instagram.com:"),
            request(b"facebook.com:65536"),
            request(b"whatsapp.net:-1"),
            request(b"whatsapp.net:0"),
            request(b"example.com@youtube.com"),
            request(b"youtube.com/"),
        ):
            self.assertEqual(classify.service(payload), "unknown")

    def test_excludes_shared_lookalike_and_invalid_hosts(self):
        for name in (
            b"youtube.com.example.org",
            b"notinstagram.com",
            b"static.fbcdn.net",
            b"googlevideo.com",
            b"192.0.2.1",
            b"[2001:db8::1]",
            b".youtube.com",
            b"-.netflix.com",
            b"\0.whatsapp.com",
            b"\xff.facebook.com",
            b"x" * 64 + b".instagram.com",
            b"a." * 125 + b"netflix.com",
        ):
            with self.subTest(host=name):
                self.assertEqual(classify.service(request(name)), "unknown")

    def test_tls_generated_in_memory(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            data = client_hello("www.instagram.com", version)
            self.assertEqual(classify.service(data), "instagram")
            self.assertEqual(classify.service(client_hello("192.0.2.1", version)), "unknown")
            self.assertEqual(classify.service(client_hello("shared.example", version)), "unknown")
            for cutoff in range(len(data)):
                self.assertEqual(classify.service(data[:cutoff]), "unknown")

    def test_incomplete_ambiguous_and_hidden_sni(self):
        name = b"\0" + vector(b"youtube.com")
        sni = b"\0\0" + vector(vector(name))
        ech = b"\xfe\x0d" + vector(bytes(8))
        self.assertEqual(classify.service(hello(sni)), "youtube")
        for extensions in (
            b"",
            sni + sni,
            sni + ech,
            sni + b"\0",
            b"\0\0" + vector(vector(name + name)),
            b"\0\0" + vector(vector(name) + b"\0"),
            b"\0\0" + vector(vector(name[:-1])),
            b"\0\0" + vector(vector(b"\x01" + name[1:])),
            b"\0\0" + vector(vector(b"\0" + vector(b"youtube.com:443"))),
            sni + b"\0\x15" + vector(bytes(16384)),
            sni + b"".join(i.to_bytes(2, "big") + vector(b"") for i in range(1, 129)),
        ):
            self.assertEqual(classify.service(hello(extensions)), "unknown")

    def test_opaque_invalid_and_truncated_inputs(self):
        for stream in (None, 0, "instagram.com", b"", b"\x16", b"\x16\x03\x01\xff\xff", bytes(500)):
            self.assertEqual(classify.service(stream), "unknown")
