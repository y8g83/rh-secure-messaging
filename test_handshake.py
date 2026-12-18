"""Run with: python -m unittest -v"""
import base64
import contextlib
import io
import json
import threading
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from certificates import create_ca, issue_certificate
from department import connect_receiver
from handshake import (
    HandshakeError, Identity, Initiator, Responder, accept_handshake, start_handshake,
)
from relay_server import RelayServer

A, B, OTHER = "Outpatient Department", "Pharmacy", "Finance Department"


def make_identity(name, ca_key, ca_cert):
    key = Ed25519PrivateKey.generate()
    return Identity(name, issue_certificate(name, key.public_key(), ca_key), key, ca_cert)


def encode(data):
    return base64.b64encode(data).decode()


def attacker_public_key():
    return encode(X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


class HandshakeCase(unittest.TestCase):
    def setUp(self):
        self.ca_key, self.ca_cert = create_ca()
        self.a, self.b, self.other = (make_identity(n, self.ca_key, self.ca_cert) for n in (A, B, OTHER))

    def run_handshake(self):
        """Return both sessions and the three messages."""
        initiator, responder = Initiator(self.a, B), Responder(self.b, A)
        hello = initiator.hello()
        reply = responder.reply(hello)
        finish, a_session = initiator.finish(reply)
        return a_session, responder.finish(finish), (hello, reply, finish)

    def rejected(self, reason):
        return self.assertRaisesRegex(HandshakeError, reason)

    def assert_sessions_match(self, a, b):
        self.assertEqual(a.send_key, b.receive_key)
        self.assertEqual(a.receive_key, b.send_key)
        self.assertEqual(a.session_id, b.session_id)


class KeyTests(HandshakeCase):
    def test_both_sides_get_the_same_keys(self):
        a, b, _ = self.run_handshake()
        self.assert_sessions_match(a, b)
        self.assertEqual((len(a.send_key), len(a.receive_key)), (32, 32))  # AES-256
        self.assertNotEqual(a.send_key, a.receive_key)  # one key for each direction

    def test_each_session_gets_new_keys(self):
        first, _, _ = self.run_handshake()
        second, _, _ = self.run_handshake()
        values = {s for x in (first, second) for s in (x.send_key, x.receive_key, x.session_id)}
        self.assertEqual(len(values), 6)

    def test_printing_a_session_hides_the_keys(self):
        session, _, _ = self.run_handshake()
        self.assertNotIn("key", repr(session))


class AttackTests(HandshakeCase):
    def test_swapped_public_key_in_hello_is_rejected(self):
        initiator, responder = Initiator(self.a, B), Responder(self.b, A)
        changed = {**initiator.hello(), "public_key": attacker_public_key()}
        with self.rejected("bad signature"):
            initiator.finish(responder.reply(changed))

    def test_swapped_public_key_in_reply_is_rejected(self):
        initiator, responder = Initiator(self.a, B), Responder(self.b, A)
        reply = responder.reply(initiator.hello())
        with self.rejected("bad signature"):
            initiator.finish({**reply, "public_key": attacker_public_key()})

    def test_wrong_department_answering_is_rejected(self):
        initiator = Initiator(self.a, B)
        reply = Responder(self.other, A).reply(initiator.hello())
        with self.rejected("wrong name"):
            initiator.finish(reply)

    def test_wrong_department_starting_is_rejected(self):
        with self.rejected("wrong name"):
            Responder(self.b, A).reply(Initiator(self.other, B).hello())

    def test_untrusted_certificate_is_rejected_by_both_sides(self):
        fake_ca = create_ca()
        with self.rejected("untrusted"):
            Responder(self.b, A).reply(Initiator(make_identity(A, *fake_ca), B).hello())
        initiator = Initiator(self.a, B)
        # The fake Pharmacy trusts the real CA, so it accepts the hello and answers
        fake_b = make_identity(B, fake_ca[0], self.ca_cert)
        reply = Responder(fake_b, A).reply(initiator.hello())
        with self.rejected("untrusted"):
            initiator.finish(reply)

    def test_bad_signature_is_rejected_by_both_sides(self):
        # The attacker has the real certificates, but not their private keys
        attacker_key = Ed25519PrivateKey.generate()
        fake_a = Identity(A, self.a.cert, attacker_key, self.ca_cert)
        fake_b = Identity(B, self.b.cert, attacker_key, self.ca_cert)

        initiator = Initiator(self.a, B)
        reply = Responder(fake_b, A).reply(initiator.hello())
        with self.rejected("bad signature"):
            initiator.finish(reply)

        initiator, responder = Initiator(fake_a, B), Responder(self.b, A)
        finish, _ = initiator.finish(responder.reply(initiator.hello()))
        with self.rejected("bad signature"):
            responder.finish(finish)

    def test_signature_for_the_wrong_role_is_rejected(self):
        initiator, responder = Initiator(self.a, B), Responder(self.b, A)
        reply = responder.reply(initiator.hello())
        wrong_role = responder._sign(b"initiator", responder._transcript)
        with self.rejected("bad signature"):
            initiator.finish({**reply, "signature": encode(wrong_role)})

    def test_replayed_hello_and_finish_are_rejected(self):
        _, _, (old_hello, _, old_finish) = self.run_handshake()
        responder = Responder(self.b, A)
        responder.reply(old_hello)  # looks fine so far, but gives the attacker no keys
        with self.rejected("bad signature"):
            responder.finish(old_finish)

    def test_replayed_reply_is_rejected(self):
        _, _, (_, old_reply, _) = self.run_handshake()
        initiator = Initiator(self.a, B)
        initiator.hello()
        with self.rejected("bad signature"):
            initiator.finish(old_reply)

    def test_same_finish_twice_is_rejected(self):
        initiator, responder = Initiator(self.a, B), Responder(self.b, A)
        finish, _ = initiator.finish(responder.reply(initiator.hello()))
        responder.finish(finish)
        with self.rejected("repeated"):
            responder.finish(finish)

    def test_broken_messages_are_rejected(self):
        hello = Initiator(self.a, B).hello()
        broken = [None, [], {}, {**hello, "step": "reply"}, {**hello, "nonce": "AAAA"},
                  {**hello, "public_key": 5}, {**hello, "cert": encode(b"not a certificate")}]
        for message in broken:
            with self.subTest(message=message), self.assertRaises(HandshakeError):
                Responder(self.b, A).reply(message)


class RecordingRelay(RelayServer):
    """A curious server that keeps a copy of everything it passes on."""

    def __init__(self):
        super().__init__(port=0)
        self.seen = []

    def deliver(self, message):
        self.seen.append(message)
        return super().deliver(message)


class RelayTests(HandshakeCase):
    def setUp(self):
        super().setUp()
        self.server = RecordingRelay()
        self.addCleanup(self.server.close)
        threading.Thread(target=self.server.run, daemon=True).start()

    def connect(self, name):
        sock = connect_receiver(name, port=self.server.port)
        sock.settimeout(5)
        self.addCleanup(sock.close)
        return sock

    def test_handshake_through_the_server_reveals_no_keys(self):
        log, results = io.StringIO(), {}
        with contextlib.redirect_stdout(log):
            a_sock, b_sock = self.connect(A), self.connect(B)
            thread = threading.Thread(
                target=lambda: results.update(b=accept_handshake(b_sock, self.b, A)))
            thread.start()
            a = start_handshake(a_sock, self.a, B)
            thread.join(5)
        self.assert_sessions_match(a, results["b"])
        self.assertEqual([m["step"] for m in self.server.seen], ["hello", "reply", "finish"])
        visible = json.dumps(self.server.seen) + log.getvalue()
        for key in (a.send_key, a.receive_key):
            for form in (encode(key), key.hex(), repr(key)):
                self.assertNotIn(form, visible)

    def test_offline_department_is_reported(self):
        with self.rejected("offline"):
            start_handshake(self.connect(A), self.a, B)


if __name__ == "__main__":
    unittest.main()
