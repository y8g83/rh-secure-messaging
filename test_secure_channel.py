"""Run with: python -m unittest -v"""
import base64
import contextlib
import dataclasses
import io
import json
import threading
import unittest
from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from certificates import create_ca
from department import connect_receiver, send_message as send_insecure
from framing import send_frame
from handshake import join_parts
from secure_channel import (
    CONFIRM, MAX_PLAINTEXT, MessageError, SecureChannel, SignedMessage, accept_channel,
    open_channel, read_header, receive_message, send_message, verify_signed_message,
)
from test_handshake import A, B, HandshakeCase, RecordingRelay


def flip(data, position):
    """Change one bit."""
    changed = bytearray(data)
    changed[position] ^= 1
    return bytes(changed)


class ChannelCase(HandshakeCase):
    def setUp(self):
        super().setUp()
        self.a_channel, self.b_channel = self.new_channels()

    def new_channels(self):
        a, b, _ = self.run_handshake()
        return SecureChannel(self.a, a), SecureChannel(self.b, b)

    def rejected(self, reason):
        return self.assertRaisesRegex(MessageError, reason)


class MessageTests(ChannelCase):
    def test_messages_work_in_both_directions(self):
        for text in ("first", "", "عربي, é, 😀"):
            for sender, receiver in ((self.a_channel, self.b_channel), (self.b_channel, self.a_channel)):
                self.assertEqual(receiver.decrypt(sender.encrypt(text.encode())).text, text)

    def test_first_reply_confirms_the_handshake(self):
        self.assertFalse(self.a_channel.confirmed)
        reply = self.b_channel.encrypt(b"", CONFIRM)
        with self.rejected("bad tag"):
            self.a_channel.decrypt(flip(reply, -1))
        self.assertFalse(self.a_channel.confirmed)  # a fake reply confirms nothing
        self.a_channel.decrypt(reply)
        self.assertTrue(self.a_channel.confirmed)

    def test_nonce_is_the_sequence_number(self):
        # Decrypt by hand, without using our own nonce code
        for sequence in range(3):
            data = self.a_channel.encrypt(b"same text")
            _, length = read_header(data)
            opened = AESGCM(self.a_channel.session.send_key).decrypt(
                sequence.to_bytes(12, "big"), data[length:], data[:length])
            self.assertEqual(opened[64:], b"same text")

    def test_session_cannot_be_used_for_two_channels(self):
        # A second channel would start at 0 again and reuse nonces
        with self.assertRaisesRegex(RuntimeError, "already used"):
            SecureChannel(self.a, self.a_channel.session)

    def test_overhead(self):
        data = self.a_channel.encrypt(b"hello")
        self.assertEqual(len(data) - len(b"hello"), 108 + len(A) + len(B))

    def test_too_large_message_does_not_use_a_number(self):
        with self.assertRaises(ValueError):
            self.a_channel.encrypt(b"x" * (MAX_PLAINTEXT + 1))
        self.b_channel.decrypt(self.a_channel.encrypt(b"next"))


class AttackTests(ChannelCase):
    def assert_still_works(self, data):
        """A valid message is accepted after a rejected one."""
        self.assertEqual(self.b_channel.decrypt(data).text, "dose: 5 mg")

    def test_changed_ciphertext_is_rejected(self):
        data = self.a_channel.encrypt(b"dose: 5 mg")
        _, length = read_header(data)
        # signature, message and tag
        for position in (length, length + 64, len(data) - 1):
            with self.subTest(position=position), self.rejected("bad tag"):
                self.b_channel.decrypt(flip(data, position))
        self.assert_still_works(data)

    def test_any_changed_header_byte_is_rejected(self):
        data = self.a_channel.encrypt(b"dose: 5 mg")
        _, length = read_header(data)
        for position in range(length):
            with self.subTest(position=position), self.assertRaises(MessageError):
                self.b_channel.decrypt(flip(data, position))
        self.assert_still_works(data)

    def test_header_is_authenticated_by_gcm(self):
        # TEXT changed to CONFIRM: both are allowed types, so only the tag can notice
        data = self.a_channel.encrypt(b"dose: 5 mg")
        with self.rejected("bad tag"):
            self.b_channel.decrypt(data[:1] + bytes([CONFIRM]) + data[2:])
        self.assert_still_works(data)

    def forge(self, make_signature):
        """Encrypt correctly with the real session key, but with another signature."""
        data = self.a_channel.encrypt(b"dose: 5 mg")
        header, length = read_header(data)
        signature = make_signature(data[:length], b"dose: 5 mg")
        sealed = AESGCM(self.a_channel.session.send_key).encrypt(
            header.sequence.to_bytes(12, "big"), signature + b"dose: 5 mg", data[:length])
        return data, data[:length] + sealed

    def test_bad_signature_is_rejected_even_with_a_valid_tag(self):
        attacker = Ed25519PrivateKey.generate()
        data, forged = self.forge(
            lambda header, text: attacker.sign(join_parts(b"RH message signature", header, text)))
        with self.rejected("bad signature"):
            self.b_channel.decrypt(forged)
        self.assert_still_works(data)

    def test_handshake_signature_is_not_a_message_signature(self):
        # Signed by the right department, but with the handshake's label
        data, forged = self.forge(
            lambda header, text: self.a.private_key.sign(join_parts(b"RH handshake signature", header, text)))
        with self.rejected("bad signature"):
            self.b_channel.decrypt(forged)
        self.assert_still_works(data)

    def test_replayed_message_is_rejected(self):
        first = self.a_channel.encrypt(b"first")
        self.b_channel.decrypt(first)
        with self.rejected("sequence"):
            self.b_channel.decrypt(first)
        self.assert_still_works(self.a_channel.encrypt(b"dose: 5 mg"))

    def test_out_of_order_message_is_rejected(self):
        first, second = self.a_channel.encrypt(b"dose: 5 mg"), self.a_channel.encrypt(b"dose: 5 mg")
        with self.rejected("sequence"):
            self.b_channel.decrypt(second)
        self.assert_still_works(first)
        self.assert_still_works(second)

    def test_message_from_another_session_is_rejected(self):
        other_a, _ = self.new_channels()
        with self.rejected("wrong session"):
            self.b_channel.decrypt(other_a.encrypt(b"old message"))
        self.assert_still_works(self.a_channel.encrypt(b"dose: 5 mg"))

    def test_message_sent_back_to_its_sender_is_rejected(self):
        data = self.a_channel.encrypt(b"dose: 5 mg")
        with self.rejected("wrong sender"):
            self.a_channel.decrypt(data)
        self.assert_still_works(data)

    def test_short_or_broken_data_is_rejected(self):
        data = self.a_channel.encrypt(b"dose: 5 mg")
        for length in range(len(data)):
            with self.assertRaises(MessageError):
                self.b_channel.decrypt(data[:length])
        self.assert_still_works(data)


class EvidenceTests(ChannelCase):
    def setUp(self):
        super().setUp()
        self.message = self.b_channel.decrypt(self.a_channel.encrypt(b"dose: 5 mg"))

    def test_saved_message_can_be_verified_later(self):
        saved = SignedMessage.from_json(self.message.to_json())
        header = verify_signed_message(saved, self.ca_cert)
        self.assertEqual((header.sender, header.receiver, saved.text), (A, B, "dose: 5 mg"))

    def test_changed_evidence_is_rejected(self):
        changes = {
            "plaintext": b"dose: 50 mg",
            "signature": flip(self.message.signature, 0),
            "header_bytes": flip(self.message.header_bytes, -1),
            "sender_cert": self.b.cert,
            "received_at": self.message.received_at + timedelta(days=1000),
        }
        for name, value in changes.items():
            with self.subTest(name), self.assertRaises(MessageError):
                verify_signed_message(dataclasses.replace(self.message, **{name: value}), self.ca_cert)

    def test_evidence_from_an_untrusted_ca_is_rejected(self):
        with self.rejected("untrusted"):
            verify_signed_message(self.message, create_ca()[1])

    def test_broken_evidence_is_rejected(self):
        for text in ("", "[]", "{}"):
            with self.assertRaises(MessageError):
                SignedMessage.from_json(text)

    def test_printing_evidence_hides_the_message(self):
        self.assertNotIn("dose", repr(self.message))


class RelayTests(ChannelCase):
    def setUp(self):
        super().setUp()
        self.log = io.StringIO()
        redirect = contextlib.redirect_stdout(self.log)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        self.server = RecordingRelay()
        self.addCleanup(self.server.close)
        threading.Thread(target=self.server.run, daemon=True).start()
        self.a_sock, self.b_sock = self.connect(A), self.connect(B)
        results = {}
        thread = threading.Thread(
            target=lambda: results.update(b=accept_channel(self.b_sock, self.b, A)))
        thread.start()
        self.a_end = open_channel(self.a_sock, self.a, B)
        thread.join(5)
        self.b_end = results["b"]

    def connect(self, name):
        sock = connect_receiver(name, port=self.server.port)
        sock.settimeout(5)
        self.addCleanup(sock.close)
        return sock

    def test_server_never_sees_the_plaintext(self):
        self.assertTrue(self.a_end.confirmed)
        secret = "Test patient 001: 500 mg amoxicillin"
        send_message(self.a_sock, self.a_end, secret)
        self.assertEqual(receive_message(self.b_sock, self.b_end).text, secret)
        send_message(self.b_sock, self.b_end, secret)
        self.assertEqual(receive_message(self.a_sock, self.a_end).text, secret)

        protected = [m for m in self.server.seen if m["type"] == "secure"]
        self.assertEqual(len(protected), 3)  # the confirmation and two messages
        for message in protected:
            self.assertNotIn(secret.encode(), base64.b64decode(message["data"]))
        self.assertNotIn(secret, json.dumps(self.server.seen) + self.log.getvalue())

    def test_insecure_message_is_not_accepted_on_a_secure_channel(self):
        send_insecure(A, B, "fake", port=self.server.port)
        with self.rejected("not a protected message"):
            receive_message(self.b_sock, self.b_end)
        # An outsider can also send rubbish that looks protected
        send_frame(self.a_sock, {"type": "secure", "to": B, "data": "AAAA"})
        with self.rejected("broken header"):
            receive_message(self.b_sock, self.b_end)
        send_message(self.a_sock, self.a_end, "real")
        self.assertEqual(receive_message(self.b_sock, self.b_end).text, "real")


if __name__ == "__main__":
    unittest.main()
