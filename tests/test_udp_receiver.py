"""Exercise the UDP lab sink using in-process datagram pairs and fake endpoints."""

import errno
import gc
import io
import os
import socket
import struct
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from tools import lab_endpoint, udp_receiver as sink


class ReceiverTests(unittest.TestCase):
    @unittest.skipUnless(
        sys.platform == "linux"
        and struct.calcsize("P") == 8
        and os.uname().machine in ("x86_64", "aarch64", "arm64"),
        "Native Linux receiver requires a supported LP64 ABI",
    )
    def test_probe_preserves_queue_and_batch_tail_counts_every_datagram(self):
        sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.enterContext(sender)
        self.enterContext(receiver)
        sender.setblocking(False)
        receiver.setblocking(False)
        # The zero-length datagram also counts as one packet.
        for i in range(sink._BATCH + 3):
            sender.send(bytes(i))
        try:
            read = sink._batched(receiver)
        except (ImportError, AttributeError):
            self.skipTest("recvmmsg unavailable")
        except OSError as error:
            if error.errno in (errno.ENOSYS, errno.EPERM):
                self.skipTest("recvmmsg disabled")
            raise
        gc.collect()
        self.assertEqual(read(), sink._BATCH)
        self.assertEqual(sink._count(receiver, read), 3)
        self.assertEqual(sink._count(receiver, read), 0)

    def test_unsupported_or_denied_probe_falls_back_before_ready(self):
        for failure in (AttributeError, ImportError, PermissionError, MemoryError):
            with (
                patch.object(sink, "_batched", side_effect=failure),
                redirect_stderr(io.StringIO()),
            ):
                self.assertIsNone(sink._prepare(Mock(), "auto"))
        with patch.object(sink, "_batched") as native:
            self.assertIsNone(sink._prepare(Mock(), "single"))
            native.assert_not_called()

    def test_runtime_failure_never_restarts_or_reports_partial_success(self):
        sock = Mock()
        with self.assertRaises(OSError):
            sink._count(sock, Mock(side_effect=[31, OSError("failed receive")]))
        sock.recv_into.assert_not_called()

    def test_ready_protocol_socket_configuration_and_idle_count(self):
        for mode, report, failure, ready in (
            ("single", False, None, "ready"),
            ("single", True, None, "ready single"),
            ("auto", True, None, "ready recvmmsg"),
            ("auto", True, PermissionError, "ready single"),
        ):
            stdin, stdout = io.StringIO("start\n"), io.StringIO()
            args = SimpleNamespace(
                address="192.0.2.8", channel=3, synchronize=1, mode=mode, report_mode=report
            )
            with (
                patch.object(sink, "require_endpoint") as guard,
                patch.object(socket, "socket") as factory,
                patch.object(
                    sink,
                    "_batched",
                    return_value=Mock(side_effect=[2, BlockingIOError]),
                    side_effect=failure,
                ),
                patch.object(sys, "stdin", stdin),
                redirect_stderr(io.StringIO()),
                redirect_stdout(stdout),
            ):
                sock = factory.return_value.__enter__.return_value
                sock.recv_into.side_effect = [0, 10, BlockingIOError]
                sink.main(args)
            guard.assert_called_once_with(tags=(2, 77))
            sock.bind.assert_called_once_with((args.address, 18003))
            self.assertEqual(
                sock.setsockopt.call_args_list,
                [
                    call(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**22),
                    call(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("@ll", 0, 600000)),
                ],
            )
            self.assertEqual(stdin.read(), "")
            self.assertEqual(stdout.getvalue(), f"{ready}\n2\n")

    def test_pooled_shares_the_request_and_counts_each_ready_socket_until_idle(self):
        sockets = [Mock() for _ in range(sink._POOL)]
        readers = [Mock(return_value=3) for _ in sockets]
        readers[0].side_effect = [32, BlockingIOError, 2]
        responses = [
            ([sockets[0], sockets[1]], [], []),
            ([sockets[0], sockets[2]], [], []),
            ([sockets[0]], [], []),
            ([], [], []),
        ]
        args = SimpleNamespace(
            address="192.0.2.8", channel=2, synchronize=0, mode="pooled", report_mode=True
        )
        with (
            patch.object(sink, "require_endpoint"),
            patch.object(socket, "socket") as factory,
            patch.object(sink, "_batched", side_effect=readers),
            patch.object(sink.select, "select", side_effect=responses) as poll,
            redirect_stdout(io.StringIO()) as stdout,
        ):
            factory.return_value.__enter__.side_effect = sockets
            sink.main(args)
        self.assertEqual(stdout.getvalue(), "ready pooled\n40\n")
        self.assertEqual(poll.call_count, 4)
        self.assertEqual(poll.call_args, call(sockets, [], [], 0.6))
        for sock in sockets:
            sock.bind.assert_called_once_with((args.address, 18002))
            sock.setsockopt.assert_any_call(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sock.setsockopt.assert_any_call(
                socket.SOL_SOCKET, socket.SO_RCVBUF, 2**22 // len(sockets)
            )
        self.assertEqual(factory.return_value.__exit__.call_count, len(sockets))

    def test_explicit_pool_requires_every_queue_before_reporting_ready(self):
        args = SimpleNamespace(address="192.0.2.8", channel=0, mode="pooled")
        with (
            patch.object(sink, "require_endpoint"),
            patch.object(socket, "socket") as factory,
            patch.object(sink, "_batched", side_effect=[Mock(), PermissionError]),
            redirect_stdout(io.StringIO()) as stdout,
            self.assertRaises(PermissionError),
        ):
            sink.main(args)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(factory.return_value.__exit__.call_count, sink._POOL)

    def test_refuse_to_open_a_socket_outside_a_child_network_namespace(self):
        with (
            patch.object(lab_endpoint.Path, "read_text", return_value="0 1000 1"),
            patch.object(os, "getuid", return_value=0),
            patch.object(os.path, "samefile", return_value=True),
            patch.object(socket, "socket") as factory,
        ):
            with self.assertRaisesRegex(ValueError, "child network namespace"):
                sink.main(Mock())
            factory.assert_not_called()

    def test_plain_and_tagged_endpoints_require_the_exact_lab_interfaces(self):
        with (
            patch.object(lab_endpoint.Path, "read_text", return_value="0 1000 1"),
            patch.object(os, "getuid", return_value=0),
            patch.object(os.path, "samefile", return_value=False),
            patch.object(socket, "if_nameindex") as links,
        ):
            links.return_value = [(1, "lo"), (2, "edge")]
            lab_endpoint.require_endpoint()
            with self.assertRaises(ValueError):
                lab_endpoint.require_endpoint(tags=(2, 77))
            links.return_value += [(3, "tag2"), (4, "tag77")]
            lab_endpoint.require_endpoint(tags=(2, 77))
            with self.assertRaises(ValueError):
                lab_endpoint.require_endpoint()
            links.return_value.append((5, "unexpected"))
            with self.assertRaises(ValueError):
                lab_endpoint.require_endpoint(tags=(2, 77))
