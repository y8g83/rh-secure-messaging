"""Authenticated key exchange between two departments.

    1. hello   initiator -> responder: certificate, X25519 public key, nonce
    2. reply   responder -> initiator: the same three things, plus a signature
    3. finish  initiator -> responder: a signature

RH Application Server passes these on. It sees only public values, so it
cannot work out the keys. If it changes anything, a signature check fails.

This file only agrees the keys. secure_channel.py uses them to protect messages.
"""
import base64
import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from certificates import (
    CERTS_DIR, CertificateError, file_name, load_certificate, load_private_key, verify_certificate,
)
from framing import recv_frame, send_frame

PROTOCOL = b"RH key exchange v1"
NONCE_SIZE = 32


class HandshakeError(Exception):
    """The handshake failed. No keys may be used."""


@dataclass
class Identity:
    """What a department needs to prove who it is and to check others."""
    name: str
    cert: x509.Certificate
    private_key: Ed25519PrivateKey = field(repr=False)
    ca_cert: x509.Certificate


def load_identity(name, folder=CERTS_DIR):
    folder = Path(folder)
    return Identity(
        name,
        load_certificate(folder / f"{file_name(name)}.crt"),
        load_private_key(folder / f"{file_name(name)}.key"),
        load_certificate(folder / "ca.crt"),
    )


@dataclass
class Session:
    """The result. repr=False keeps the keys out of prints and logs."""
    peer_name: str
    session_id: bytes  # not secret
    send_key: bytes = field(repr=False)
    receive_key: bytes = field(repr=False)
    peer_cert: x509.Certificate  # already verified
    confirmed: bool  # do we know the other side finished? Only the responder does at first
    _claimed: bool = field(default=False, repr=False)

    def claim(self):
        """Allow one use only, so the same key and nonce can never be used twice."""
        if self._claimed:
            raise RuntimeError("session already used: do a new handshake")
        self._claimed = True


# ---------- The two sides ----------

class _Side:
    """What both sides share. Each object works for one handshake only."""

    def __init__(self, identity, peer_name):
        self.identity = identity
        self.peer_name = peer_name
        self._ephemeral = X25519PrivateKey.generate()  # fresh for every handshake
        self._hello_fields = [
            identity.cert.public_bytes(Encoding.DER),
            self._ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            os.urandom(NONCE_SIZE),
        ]
        self._step = "start"

    def _move(self, current, following):
        if self._step != current:
            raise HandshakeError("handshake step repeated or out of order")
        self._step = following

    def _message(self, step, **fields):
        encoded = {name: base64.b64encode(value).decode() for name, value in fields.items()}
        return {"type": "handshake", "step": step, "from": self.identity.name, "to": self.peer_name, **encoded}

    def _public_values(self):
        cert, public_key, nonce = self._hello_fields
        return {"cert": cert, "public_key": public_key, "nonce": nonce}

    def _read_public_values(self, message, step):
        """Check the other side's certificate and name. Return its three values."""
        cert_bytes = _read(message, step, "cert")
        public_key = _read(message, step, "public_key", size=32)
        nonce = _read(message, step, "nonce", size=NONCE_SIZE)
        try:
            cert = x509.load_der_x509_certificate(cert_bytes)
            self._peer_signing_key = verify_certificate(cert, self.peer_name, self.identity.ca_cert)
        except (ValueError, CertificateError) as error:
            raise HandshakeError(f"certificate rejected: {error}") from error
        self._peer_cert = cert
        return [cert_bytes, public_key, nonce]

    def _sign(self, role, transcript):
        return self.identity.private_key.sign(_signed_data(role, transcript))

    def _check_signature(self, role, transcript, signature):
        try:
            self._peer_signing_key.verify(signature, _signed_data(role, transcript))
        except InvalidSignature as error:
            raise HandshakeError("bad signature: the handshake was changed, replayed or forged") from error

    def _derive(self, peer_public_key, transcript):
        """Return (initiator-to-responder key, responder-to-initiator key, session ID).

        Call this only after the other side's signature has been checked.
        """
        try:
            shared = self._ephemeral.exchange(X25519PublicKey.from_public_bytes(peer_public_key))
        except ValueError as error:  # a weak key that gives an all-zero secret
            raise HandshakeError("unsafe X25519 public key") from error
        self._ephemeral = None  # never use it again
        return (
            _hkdf(shared, transcript, b"initiator to responder key", 32),
            _hkdf(shared, transcript, b"responder to initiator key", 32),
            _hkdf(shared, transcript, b"session id", 16),
        )


class Initiator(_Side):
    """The department that starts."""

    def hello(self):
        self._move("start", "waiting for reply")
        return self._message("hello", **self._public_values())

    def finish(self, reply):
        """Check the reply. Return (finish message, Session)."""
        self._move("waiting for reply", "done")
        theirs = self._read_public_values(reply, "reply")
        transcript = _transcript(self.identity.name, self._hello_fields, self.peer_name, theirs)
        self._check_signature(b"responder", transcript, _read(reply, "reply", "signature"))
        to_responder, to_initiator, session_id = self._derive(theirs[1], transcript)
        message = self._message("finish", signature=self._sign(b"initiator", transcript))
        return message, Session(self.peer_name, session_id, to_responder, to_initiator,
                                self._peer_cert, confirmed=False)


class Responder(_Side):
    """The department that answers."""

    def reply(self, hello):
        self._move("start", "waiting for finish")
        self._theirs = self._read_public_values(hello, "hello")
        self._transcript = _transcript(self.peer_name, self._theirs, self.identity.name, self._hello_fields)
        return self._message("reply", **self._public_values(),
                             signature=self._sign(b"responder", self._transcript))

    def finish(self, message):
        """Check the finish message. Return the Session."""
        self._move("waiting for finish", "done")
        self._check_signature(b"initiator", self._transcript, _read(message, "finish", "signature"))
        to_responder, to_initiator, session_id = self._derive(self._theirs[1], self._transcript)
        return Session(self.peer_name, session_id, to_initiator, to_responder,
                       self._peer_cert, confirmed=True)


# ---------- Small helpers ----------

def join_parts(*parts):
    """Put each part's length before it, so parts cannot run into each other."""
    return b"".join(len(part).to_bytes(4, "big") + part for part in parts)


def _transcript(initiator_name, initiator_fields, responder_name, responder_fields):
    """Everything both sides said, in a fixed order."""
    return join_parts(PROTOCOL,
                 b"initiator", initiator_name.encode(), *initiator_fields,
                 b"responder", responder_name.encode(), *responder_fields)


def _signed_data(role, transcript):
    """The signer's role is included, so one side's signature cannot pass as the other's."""
    return join_parts(b"RH handshake signature", role, transcript)


def _hkdf(shared, transcript, purpose, length):
    digest = hashes.Hash(hashes.SHA256())
    digest.update(transcript)
    return HKDF(hashes.SHA256(), length, salt=digest.finalize(), info=join_parts(PROTOCOL, purpose)).derive(shared)


def _read(message, step, name, size=None):
    """Read one field from a message that may be broken or hostile."""
    try:
        if message["type"] != "handshake" or message["step"] != step:
            raise HandshakeError(f"expected a handshake {step} message")
        value = base64.b64decode(message[name], validate=True)
    except (KeyError, TypeError, ValueError) as error:
        raise HandshakeError(f"missing or broken field: {name}") from error
    if size is not None and len(value) != size:
        raise HandshakeError(f"wrong size: {name}")
    return value


# ---------- Over the network, through RH Application Server ----------
# sock comes from department.connect_receiver(). Set a timeout on it, because
# the server could drop a message and leave us waiting.

def start_handshake(sock, identity, peer_name):
    side = Initiator(identity, peer_name)
    send_frame(sock, side.hello())
    message, session = side.finish(_receive(sock))
    send_frame(sock, message)
    return session


def accept_handshake(sock, identity, peer_name):
    side = Responder(identity, peer_name)
    send_frame(sock, side.reply(_receive(sock)))
    return side.finish(_receive(sock))


def _receive(sock):
    message = recv_frame(sock)
    if message is None:
        raise HandshakeError("the connection closed")
    if isinstance(message, dict) and message.get("type") == "status":
        raise HandshakeError("the other department is offline")
    return message
