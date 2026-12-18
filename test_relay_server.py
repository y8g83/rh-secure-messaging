"""Run with: python -m unittest -v"""
import contextlib
import io
import threading
import time
import unittest
from unittest import mock

import relay_server
from department import connect_receiver, send_message
from framing import recv_frame, send_frame
from relay_server import RelayServer

BIG = 1_000_000


class SeveralDepartmentsTests(unittest.TestCase):
    def setUp(self):
        redirect = contextlib.redirect_stdout(io.StringIO())
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        self.server = RelayServer(port=0)
        self.addCleanup(self.server.close)
        threading.Thread(target=self.server.run, daemon=True).start()

    def connect(self, name):
        sock = connect_receiver(name, port=self.server.port)
        sock.settimeout(5)
        self.addCleanup(sock.close)
        return sock

    def test_slow_department_does_not_delay_others(self):
        slow = self.connect("Finance Department")  # connected, but never reads
        pharmacy = self.connect("Pharmacy")
        delivered = []

        def fill():
            with contextlib.suppress(OSError):
                while send_message("Inpatient Department", "Finance Department", "x" * BIG,
                                   port=self.server.port):
                    delivered.append(time.monotonic())

        sender = threading.Thread(target=fill, daemon=True)
        started = time.monotonic()
        sender.start()
        # Wait until nothing more fits, so the server is stuck sending to Finance
        while time.monotonic() - max([started, *delivered]) < 0.5:
            self.assertLess(time.monotonic() - started, 20, "Finance never became slow")
            time.sleep(0.05)

        result = []
        other = threading.Thread(daemon=True, target=lambda: result.append(
            send_message("Outpatient Department", "Pharmacy", "urgent", port=self.server.port)))
        other.start()
        other.join(3)
        self.assertTrue(sender.is_alive())  # Finance is still stuck
        self.assertEqual(result, [True])
        self.assertEqual(recv_frame(pharmacy)["text"], "urgent")
        slow.close()  # lets the stuck sender finish
        sender.join(5)

    def test_messages_to_one_department_are_not_mixed_up(self):
        # Two sends at once on one connection could mix their bytes together
        pharmacy = self.connect("Pharmacy")
        sending, overlaps = set(), []

        def slow_send(conn, message):
            if conn in sending:
                overlaps.append(message)
            sending.add(conn)
            time.sleep(0.02)  # gives another thread time to get in, if it can
            send_frame(conn, message)
            sending.discard(conn)

        texts = [f"message {number}" for number in range(8)]
        threads = [threading.Thread(target=send_message, args=("Finance Department", "Pharmacy", text),
                                    kwargs={"port": self.server.port}, daemon=True) for text in texts]
        with mock.patch.object(relay_server, "send_frame", slow_send):
            for thread in threads:
                thread.start()
            received = [recv_frame(pharmacy)["text"] for _ in texts]
            for thread in threads:
                thread.join(5)
        self.assertEqual(overlaps, [])
        self.assertEqual(sorted(received), texts)


if __name__ == "__main__":
    unittest.main()
