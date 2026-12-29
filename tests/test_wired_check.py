"""Exercise the bench protocol over local socket pairs only."""

import socket
import unittest
from concurrent.futures import ThreadPoolExecutor

from tools import wired_check as wired


class WiredCheckTests(unittest.TestCase):
    def test_address_scope_and_direction(self):
        self.assertEqual(wired.endpoints("server", None)[1], (wired.SERVER, wired.PORT))
        for bad in ("fe80::1", "fe80::2%eth0", "2001:db8::2", "ff02::1", "::1"):
            with self.assertRaises(ValueError):
                wired.endpoints("client", ("lo", "fe80::1", bad))
        family, local, remote = wired.endpoints("client", ("lo", "fe80::1", "fe80::2"))
        self.assertEqual(family, socket.AF_INET6)
        self.assertEqual(local[1], 0)
        self.assertEqual(remote, ("fe80::2", wired.PORT, 0, socket.if_nametoindex("lo")))

    def test_both_directions(self):
        client, server = socket.socketpair()
        with ThreadPoolExecutor(1) as pool, client, server:
            client.settimeout(5)
            server.settimeout(5)
            result = pool.submit(wired.serve, server)
            up, down = wired.measure(client)
            self.assertGreater(min(up, down), 0)
            self.assertEqual(wired.SIZE, 32 * 1024 * 1024)
            result.result(timeout=5)

    def test_rejects_short_and_wrong_payloads(self):
        for data in (b"partial", next(wired.blocks(b"D"))):
            client, server = socket.socketpair()
            with client, server, self.assertRaisesRegex(ValueError, "offset 0"):
                client.settimeout(3)
                server.settimeout(3)
                client.sendall(data)
                client.shutdown(socket.SHUT_WR)
                wired.serve(server)
