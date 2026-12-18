"""Protected messages between two departments, using the phase 3 session keys.

A protected message is:

    header | AES-256-GCM( signature | message ) | tag

The header can be read by anyone but not changed. The signature proves to
others, later, which department wrote the message.
"""
import base64
import json
import struct
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import NamedTuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding

from certificates import CertificateError, verify_certificate
from framing import recv_frame, send_frame
from handshake import accept_handshake, join_parts, start_handshake

VERSION = 1
# Message types. The last three are used by file_transfer.py
CONFIRM, TEXT, FILE_DETAILS, FILE_CHUNK, FILE_RECEIVED = range(1, 6)
SIGNATURE_SIZE, TAG_SIZE = 64, 16
MAX_PLAINTEXT = 1024 * 1024 + 24  # 1 MB, plus the label on a file chunk
MAX_MESSAGES = 2 ** 32  # in each direction; after that, start a new session


class MessageError(Exception):
    """The message was rejected. The channel still works for the next valid one."""


# ---------- Header ----------

class Header(NamedTuple):
    version: int
    kind: int
    session_id: bytes
    sender: str
    receiver: str
    sequence: int

    def encode(self):
        sender, receiver = self.sender.encode(), self.receiver.encode()
        return (struct.pack("!BB16s", self.version, self.kind, self.session_id)
                + bytes([len(sender)]) + sender
                + bytes([len(receiver)]) + receiver
                + struct.pack("!Q", self.sequence))


def read_header(data):
    """Return (Header, its length in bytes). Nothing in it is trusted yet."""
    try:
        version, kind, session_id = struct.unpack_from("!BB16s", data)
        position, names = 18, []
        for _ in range(2):
            end = position + 1 + data[position]
            names.append(data[position + 1:end].decode())
            position = end
        (sequence,) = struct.unpack_from("!Q", data, position)
    except (struct.error, IndexError, ValueError) as error:
        raise MessageError("broken header") from error
    return Header(version, kind, session_id, *names, sequence), position + 8


# ---------- Signed messages, kept as evidence ----------

@dataclass(frozen=True)
class SignedMessage:
    """A message with proof of who sent it. Contains the readable message, so store it safely."""
    header_bytes: bytes
    plaintext: bytes = field(repr=False)  # keeps patient data out of logs
    signature: bytes
    sender_cert: x509.Certificate
    received_at: datetime  # the receiver's own clock; the sender did not sign this

    @property
    def header(self):
        return read_header(self.header_bytes)[0]

    @property
    def text(self):
        return self.plaintext.decode("utf-8")

    def to_json(self):
        encode = lambda data: base64.b64encode(data).decode()
        return json.dumps({
            "header": encode(self.header_bytes),
            "plaintext": encode(self.plaintext),
            "signature": encode(self.signature),
            "sender_cert": encode(self.sender_cert.public_bytes(Encoding.DER)),
            "received_at": self.received_at.isoformat(),
        })

    @classmethod
    def from_json(cls, text):
        try:
            data = json.loads(text)
            decode = lambda name: base64.b64decode(data[name], validate=True)
            received_at = datetime.fromisoformat(data["received_at"])
            if received_at.tzinfo is None:
                raise ValueError("received_at has no time zone")
            return cls(decode("header"), decode("plaintext"), decode("signature"),
                       x509.load_der_x509_certificate(decode("sender_cert")), received_at)
        except (KeyError, TypeError, ValueError) as error:
            raise MessageError("broken evidence") from error


def verify_signed_message(message, ca_cert):
    """Check who sent a message, now or later. Return its Header, or raise MessageError.

    Needs only the trusted CA certificate, not the session keys.
    """
    header, length = read_header(message.header_bytes)
    if length != len(message.header_bytes):
        raise MessageError("broken header")
    try:
        public_key = verify_certificate(message.sender_cert, header.sender, ca_cert, message.received_at)
        public_key.verify(message.signature, _signed_data(message.header_bytes, message.plaintext))
    except CertificateError as error:
        raise MessageError(f"certificate rejected: {error}") from error
    except InvalidSignature as error:
        raise MessageError("bad signature") from error
    return header


def _signed_data(header_bytes, plaintext):
    """The fixed label means a handshake signature can never pass as a message signature."""
    return join_parts(b"RH message signature", header_bytes, plaintext)


# ---------- The channel ----------

def _nonce(sequence):
    """96 bits. Unique, because each key has one sender that never repeats a number."""
    return sequence.to_bytes(12, "big")


class SecureChannel:
    """Encrypts and decrypts for one department in one session."""

    def __init__(self, identity, session):
        session.claim()  # a second channel would restart at 0 and reuse nonces
        self.identity = identity
        self.session = session
        self.confirmed = session.confirmed  # do we know the other side has the keys?
        self.closed = False
        self._send_sequence = 0
        self._receive_sequence = 0
        self._lock = threading.Lock()

    def close(self):
        """End the session. Nothing more can be sent or received with it."""
        self.closed = True

    def _check_open(self):
        if self.closed:
            raise MessageError("this session has ended: start a new one")

    def encrypt(self, plaintext, kind=TEXT):
        self._check_open()
        if len(plaintext) > MAX_PLAINTEXT:
            raise ValueError("message is too large")
        with self._lock:
            sequence = self._send_sequence
            if sequence >= MAX_MESSAGES:
                raise ValueError("too many messages: start a new session")
            self._send_sequence += 1  # before encrypting, so it is never used twice
        header = Header(VERSION, kind, self.session.session_id,
                        self.identity.name, self.session.peer_name, sequence).encode()
        signature = self.identity.private_key.sign(_signed_data(header, plaintext))
        return header + AESGCM(self.session.send_key).encrypt(_nonce(sequence), signature + plaintext, header)

    def decrypt(self, data):
        """Return a SignedMessage, or raise MessageError and change nothing."""
        self._check_open()
        with self._lock:
            header, length = read_header(data)
            self._check_header(header)
            header_bytes = data[:length]
            try:
                opened = AESGCM(self.session.receive_key).decrypt(
                    _nonce(header.sequence), data[length:], header_bytes)
            except InvalidTag as error:
                raise MessageError("bad tag: the message was changed or forged") from error
            message = SignedMessage(header_bytes, opened[SIGNATURE_SIZE:], opened[:SIGNATURE_SIZE],
                                    self.session.peer_cert, datetime.now(timezone.utc))
            verify_signed_message(message, self.identity.ca_cert)
            # Only now do we trust it
            self._receive_sequence += 1
            self.confirmed = True
            return message

    def _check_header(self, header):
        if header.version != VERSION:
            raise MessageError("unknown version")
        if not CONFIRM <= header.kind <= FILE_RECEIVED:
            raise MessageError("unknown message type")
        if header.session_id != self.session.session_id:
            raise MessageError("wrong session")
        if (header.sender, header.receiver) != (self.session.peer_name, self.identity.name):
            raise MessageError("wrong sender or receiver")
        if header.sequence != self._receive_sequence:
            raise MessageError("wrong sequence number: replayed, missing or out of order")


# ---------- Over the network, through RH Application Server ----------
# As in handshake.py: set a timeout on sock, because the server could drop a message.

def open_channel(sock, identity, peer_name):
    """Start a session. Returns only after B's encrypted reply proves B has the keys."""
    channel = SecureChannel(identity, start_handshake(sock, identity, peer_name))
    if receive_message(sock, channel).header.kind != CONFIRM:
        raise MessageError("expected the handshake confirmation")
    return channel


def accept_channel(sock, identity, peer_name):
    """Answer a session, then send the encrypted confirmation."""
    channel = SecureChannel(identity, accept_handshake(sock, identity, peer_name))
    send_message(sock, channel, "", kind=CONFIRM)
    return channel


def send_message(sock, channel, text, kind=TEXT):
    send_data(sock, channel, text.encode("utf-8"), kind)


def send_data(sock, channel, plaintext, kind):
    data = channel.encrypt(plaintext, kind)
    # "to" only tells the server where to send it. The receiver trusts the header instead.
    send_frame(sock, {"type": "secure", "to": channel.session.peer_name,
                      "data": base64.b64encode(data).decode()})


def receive_message(sock, channel):
    """Return the next SignedMessage. Its type is in .header.kind."""
    frame = recv_frame(sock)
    if frame is None:
        raise ConnectionError("the connection closed")
    try:
        if frame["type"] == "status":
            raise MessageError("not delivered: the other department is offline")
        if frame["type"] != "secure":  # never fall back to unprotected messages
            raise MessageError("not a protected message")
        data = base64.b64decode(frame["data"], validate=True)
    except (KeyError, TypeError, ValueError) as error:
        raise MessageError("broken message") from error
    return channel.decrypt(data)
