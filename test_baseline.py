"""Run with: python -m unittest -v"""
import socket
import threading
import unittest

from department import connect_receiver, send_message
from framing import recv_frame, send_frame
from relay_server import RelayServer


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.server = RelayServer(port=0)
        self.addCleanup(self.server.close)
        threading.Thread(target=self.server.run, daemon=True).start()

    def test_message_arrives_unchanged(self):
        with connect_receiver("Pharmacy", port=self.server.port) as pharmacy:
            pharmacy.settimeout(5)
            text = "Allergy note: عربي, é, 😀"
            self.assertTrue(send_message("Outpatient Department", "Pharmacy", text, port=self.server.port))
            self.assertEqual(recv_frame(pharmacy)["text"], text)

    def test_offline_department_is_reported(self):
        self.assertFalse(send_message("Pharmacy", "Finance Department", "hi", port=self.server.port))

    def test_large_message_is_reassembled(self):
        a, b = socket.socketpair()
        with a, b:
            message = {"text": "x" * 1_000_000}
            thread = threading.Thread(target=send_frame, args=(a, message))
            thread.start()
            self.assertEqual(recv_frame(b), message)
            thread.join()


if __name__ == "__main__":
    unittest.main()
