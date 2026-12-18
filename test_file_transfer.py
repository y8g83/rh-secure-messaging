"""Run with: python -m unittest -v"""
import base64
import contextlib
import hashlib
import io
import os
import socket
import tempfile
import threading
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

import file_transfer
from department import connect_receiver
from file_transfer import (
    CHUNK_SIZE, FileDetails, FileTransferError, check_file_name, count_chunks, encode_chunk,
    receive_file, send_file,
)
from framing import send_frame
from secure_channel import (
    FILE_CHUNK, FILE_DETAILS, FILE_RECEIVED, TEXT, MessageError, accept_channel, open_channel,
    receive_message, send_data, verify_signed_message,
)
from test_handshake import A, B, RecordingRelay
from test_secure_channel import ChannelCase, flip

MB = 1024 * 1024


def connect(name, server):
    sock = connect_receiver(name, port=server.port)
    sock.settimeout(10)
    return sock


class FileCase(ChannelCase):
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.outbox, self.inbox = Path(folder.name, "outbox"), Path(folder.name, "inbox")
        self.outbox.mkdir()
        self.inbox.mkdir()
        self.a_sock, self.b_sock = socket.socketpair()
        for sock in (self.a_sock, self.b_sock):
            sock.settimeout(10)
            self.addCleanup(sock.close)

    def make_file(self, content, name="scan.bin"):
        path = self.outbox / name
        path.write_bytes(content)
        return path

    def rejected(self, reason):
        return self.assertRaisesRegex(FileTransferError, reason)


class TransferTests(FileCase):
    def test_files_arrive_identical_through_the_server(self):
        with contextlib.redirect_stdout(io.StringIO()):
            server = RecordingRelay()
            self.addCleanup(server.close)
            threading.Thread(target=server.run, daemon=True).start()
            with connect(A, server) as a_sock, connect(B, server) as b_sock:
                results, sizes = [], (0, 5, MB, MB + 1, 20 * MB)

                def receiver():
                    channel = accept_channel(b_sock, self.b, A)
                    for _ in sizes:
                        results.append(receive_file(b_sock, channel, self.inbox))

                thread = threading.Thread(target=receiver)
                thread.start()
                channel = open_channel(a_sock, self.a, B)
                for size in sizes:  # all in one session
                    content = os.urandom(size)
                    path = self.make_file(content, f"made-up-scan-{size}.bin")
                    details = send_file(a_sock, channel, path)
                    with self.subTest(size=size):
                        self.assertEqual((self.inbox / path.name).read_bytes(), content)
                        self.assertEqual(details.chunks, {0: 0, 5: 1, MB: 1, MB + 1: 2, 20 * MB: 20}[size])
                thread.join(10)

        self.assertEqual(len(list(self.inbox.iterdir())), len(sizes))  # no temporary files left
        visible = b"".join(base64.b64decode(m["data"]) for m in server.seen if m["type"] == "secure")
        # Long enough not to appear in the ciphertext by chance
        self.assertFalse(content[:32] in visible)
        self.assertFalse(b"made-up-scan" in visible)
        header = verify_signed_message(results[-1].evidence, self.ca_cert)
        self.assertEqual(header.sender, A)

    def test_both_sides_stop_when_the_server_drops_a_chunk(self):
        class DroppingRelay(RecordingRelay):
            def deliver(self, message):
                protected = sum(m["type"] == "secure" for m in self.seen)
                delivered = super().deliver(message) if protected != 3 else True
                if protected == 3:  # the confirmation, details and first chunk have passed
                    self.seen.append(message)
                return delivered

        errors = {}
        with contextlib.redirect_stdout(io.StringIO()):
            server = DroppingRelay()
            self.addCleanup(server.close)
            threading.Thread(target=server.run, daemon=True).start()
            with connect(A, server) as a_sock, connect(B, server) as b_sock:
                def receiver():
                    with b_sock:  # closes it on failure, which tells the sender
                        try:
                            receive_file(b_sock, accept_channel(b_sock, self.b, A), self.inbox)
                        except FileTransferError as error:
                            errors["receiver"] = str(error)

                thread = threading.Thread(target=receiver)
                thread.start()
                channel = open_channel(a_sock, self.a, B)
                with self.assertRaises(FileTransferError):
                    send_file(a_sock, channel, self.make_file(os.urandom(5 * MB)))
                thread.join(10)
        self.assertIn("sequence", errors["receiver"])
        self.assertTrue(channel.closed)
        self.assertEqual(list(self.inbox.iterdir()), [])

    def test_whole_file_is_never_in_memory(self):
        path = self.make_file(os.urandom(20 * MB))
        thread = threading.Thread(target=receive_file, args=(self.b_sock, self.b_channel, self.inbox))
        tracemalloc.start()
        try:
            thread.start()
            send_file(self.a_sock, self.a_channel, path)
            thread.join(10)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 18 * MB)  # sender and receiver together, for a 20 MB file


class RejectedTests(FileCase):
    """The attacker controls what arrives. Nothing may be left in the inbox."""

    def messages(self, content=None, **changes):
        """The plaintext messages for a three-chunk file, with changed details if wanted."""
        content = os.urandom(2 * MB + 10) if content is None else content
        details = FileDetails(bytes(16), "scan.bin", len(content), count_chunks(len(content)),
                              hashlib.sha256(content).digest())._replace(**changes)
        chunks = [(FILE_CHUNK, encode_chunk(details.file_id, i // CHUNK_SIZE + 1, content[i:i + CHUNK_SIZE]))
                  for i in range(0, len(content), CHUNK_SIZE)]
        return [(FILE_DETAILS, details.encode())] + chunks

    def seal(self, messages):
        """Encrypt and sign them as the real department A."""
        return [self.a_channel.encrypt(plaintext, kind) for kind, plaintext in messages]

    @contextlib.contextmanager
    def arriving(self, sealed):
        """Deliver these messages to B, then close the connection."""
        def feed():
            with contextlib.suppress(OSError):
                for data in sealed:
                    send_frame(self.a_sock, {"type": "secure", "data": base64.b64encode(data).decode()})
                self.a_sock.shutdown(socket.SHUT_WR)

        thread = threading.Thread(target=feed)
        thread.start()
        try:
            yield
        finally:
            self.b_sock.close()
            thread.join(10)

    def assert_rejected(self, reason, sealed, left=(), **options):
        with self.arriving(sealed), self.rejected(reason):
            receive_file(self.b_sock, self.b_channel, self.inbox, **options)
        self.assertEqual(self.inbox_names(), list(left))  # no partial file
        self.assertTrue(self.b_channel.closed)

    def inbox_names(self):
        return [path.name for path in self.inbox.iterdir()]

    # Changed on the way, for example by the server

    def test_missing_chunk_is_rejected(self):
        sealed = self.seal(self.messages())
        self.assert_rejected("sequence", sealed[:2] + sealed[3:])

    def test_changed_chunk_is_rejected(self):
        sealed = self.seal(self.messages())
        sealed[2] = flip(sealed[2], 5000)
        self.assert_rejected("bad tag", sealed)

    def test_repeated_chunk_is_rejected(self):
        sealed = self.seal(self.messages())
        self.assert_rejected("sequence", sealed[:2] + sealed[1:])

    def test_reordered_chunks_are_rejected(self):
        details, first, second, third = self.seal(self.messages())
        self.assert_rejected("sequence", [details, second, first, third])

    def test_early_ending_is_rejected(self):
        self.assert_rejected("connection closed", self.seal(self.messages())[:-1])

    # Correctly encrypted and signed, but wrong: a bug or a hacked department

    def test_signed_missing_chunk_is_rejected(self):
        messages = self.messages()
        self.assert_rejected("chunk number", self.seal(messages[:2] + messages[3:]))

    def test_signed_repeated_chunk_is_rejected(self):
        messages = self.messages()
        self.assert_rejected("chunk number", self.seal(messages[:2] + messages[1:]))

    def test_signed_reordered_chunks_are_rejected(self):
        details, first, second, third = self.messages()
        self.assert_rejected("chunk number", self.seal([details, second, first, third]))

    def test_chunk_from_another_file_is_rejected(self):
        messages, other = self.messages(), self.messages(file_id=bytes([1]) * 16)
        self.assert_rejected("another file", self.seal(messages[:2] + other[2:]))

    def test_other_message_during_transfer_is_rejected(self):
        messages = self.messages()
        self.assert_rejected("unexpected type", self.seal([messages[0], (TEXT, messages[1][1])]))

    def test_wrong_hash_is_rejected(self):
        self.assert_rejected("wrong hash", self.seal(self.messages(sha256=bytes(32))))

    def test_wrong_hash_of_empty_file_is_rejected(self):
        self.assert_rejected("wrong hash", self.seal(self.messages(b"", sha256=bytes(32))))

    def test_wrong_size_is_rejected(self):
        for size in (2 * MB + 9, 2 * MB + 11):  # the hash matches the data, only the size is wrong
            with self.subTest(size=size):
                self.setUp()
                self.assert_rejected("wrong size", self.seal(self.messages(size=size)))

    def test_wrong_number_of_chunks_is_rejected(self):
        self.assert_rejected("number of chunks", self.seal(self.messages(chunks=2)))

    def test_too_large_file_is_rejected_before_any_chunk(self):
        self.assert_rejected("too large", self.seal(self.messages()[:1]), max_size=2 * MB)

    def test_broken_details_are_rejected(self):
        for changes in ({"size": -1}, {"size": "5"}, {"size": 1.5}, {"chunks": None},
                        {"file_id": b"short"}, {"sha256": b"short"}):
            with self.subTest(changes):
                self.setUp()
                self.assert_rejected("broken", self.seal(self.messages(**changes)))
        for plaintext in (b"", b"[]", b"{}", b"\xff"):
            with self.subTest(plaintext):
                self.setUp()
                self.assert_rejected("broken", self.seal([(FILE_DETAILS, plaintext)]))

    def test_unsafe_file_name_is_rejected_by_the_receiver(self):
        self.assert_rejected("unsafe", self.seal(self.messages(name="../scan.bin")))
        self.assertFalse((self.inbox.parent / "scan.bin").exists())

    def test_existing_file_is_not_overwritten(self):
        (self.inbox / "scan.bin").write_bytes(b"precious")
        self.assert_rejected("already exists", self.seal(self.messages())[:1], left=["scan.bin"])
        self.assertEqual((self.inbox / "scan.bin").read_bytes(), b"precious")

    def test_file_created_during_transfer_is_not_overwritten(self):
        calls = []

        def watch(*args):
            calls.append(1)
            if len(calls) == 3:
                (self.inbox / "scan.bin").write_bytes(b"precious")
            return receive_message(*args)

        sealed = self.seal(self.messages())
        with mock.patch.object(file_transfer, "receive_message", watch):
            self.assert_rejected("already exists", sealed, left=["scan.bin"])
        self.assertEqual((self.inbox / "scan.bin").read_bytes(), b"precious")

    def test_final_name_appears_only_at_the_end(self):
        seen = []

        def watch(*args):
            seen.append(self.inbox_names())
            return receive_message(*args)

        with self.arriving(self.seal(self.messages())):
            with mock.patch.object(file_transfer, "receive_message", watch):
                receive_file(self.b_sock, self.b_channel, self.inbox)
        self.assertEqual(seen[0], [])  # before the details
        self.assertEqual(len(seen), 4)
        for names in seen[1:]:  # before each chunk
            self.assertEqual([Path(name).suffix for name in names], [".part"])
        self.assertEqual(self.inbox_names(), ["scan.bin"])


class FileNameTests(unittest.TestCase):
    def test_unsafe_names_are_rejected(self):
        names = ["", ".", "..", "../x", "a/b", "a\\b", "/etc/passwd", "C:\\x", "C:x", "x:stream",
                 ".hidden", " x", "x ", "x.", "a\nb", "a\0b", "a?b", "a*b", 'a"b', "a|b", "<a>",
                 "NUL", "nul.txt", "CON .txt", "com1.tar.gz", "LPT¹", "CONOUT$",
                 "invoice\u202etxt.exe", "\ud800", "x" * 201, None, 5]
        for name in names:
            with self.subTest(name=ascii(name)), self.assertRaisesRegex(FileTransferError, "unsafe"):
                check_file_name(name)

    def test_normal_names_are_accepted(self):
        for name in ("scan.bin", "Blood test (1).pdf", "تقرير.pdf", "résumé.txt", "console.log", "README"):
            with self.subTest(name=ascii(name)):
                check_file_name(name)


class SenderTests(FileCase):
    def test_problem_before_sending_keeps_the_session(self):
        with self.rejected("cannot read"):
            send_file(self.a_sock, self.a_channel, self.outbox / "missing.bin")
        with mock.patch.object(file_transfer, "MAX_FILE_SIZE", 10), self.rejected("too large"):
            send_file(self.a_sock, self.a_channel, self.make_file(b"x" * 11))
        self.assertFalse(self.a_channel.closed)

    def test_sender_stops_when_the_receiver_has_gone(self):
        send_frame(self.b_sock, {"type": "status", "ok": False})  # what the server says
        with mock.patch.object(file_transfer, "send_data", wraps=send_data) as sent:
            with self.rejected("offline"):
                send_file(self.a_sock, self.a_channel, self.make_file(os.urandom(100)))
        self.assertEqual(sent.call_count, 1)  # the details, but no chunks
        with self.assertRaisesRegex(MessageError, "session has ended"):
            self.a_channel.encrypt(b"more")
        with self.assertRaisesRegex(MessageError, "session has ended"):
            self.a_channel.decrypt(self.b_channel.encrypt(b"more"))

    def test_wrong_confirmation_is_rejected(self):
        def wrong_receiver():
            receive_message(self.b_sock, self.b_channel)
            send_data(self.b_sock, self.b_channel, bytes(48), FILE_RECEIVED)

        thread = threading.Thread(target=wrong_receiver)
        thread.start()
        with self.rejected("did not confirm"):
            send_file(self.a_sock, self.a_channel, self.make_file(b""))
        thread.join(10)

    def test_file_that_shrinks_while_sending_is_rejected(self):
        path = self.make_file(b"x" * 100)
        describe = file_transfer._describe

        def describe_then_shrink(file, name):
            details = describe(file, name)
            os.truncate(path, 50)
            return details

        errors = []

        def receiver():
            try:
                receive_file(self.b_sock, self.b_channel, self.inbox)
            except FileTransferError as error:
                errors.append(str(error))
                self.b_sock.close()

        thread = threading.Thread(target=receiver)
        thread.start()
        with mock.patch.object(file_transfer, "_describe", describe_then_shrink):
            with self.assertRaises(FileTransferError):
                send_file(self.a_sock, self.a_channel, path)
        thread.join(10)
        self.assertIn("wrong size", errors[0])
        self.assertEqual(list(self.inbox.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
