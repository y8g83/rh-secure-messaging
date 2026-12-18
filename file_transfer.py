"""Send files over the secure channel, 1 MB at a time.

    1. details   sender -> receiver: file ID, name, size, number of chunks, SHA-256
    2. chunks    sender -> receiver: numbered pieces of the file
    3. received  receiver -> sender: "I have the whole file and the hash matches"

Each of these is a normal protected message, so it is encrypted, signed and
numbered. If anything goes wrong, both the transfer and the session end.
"""
import hashlib
import json
import os
import select
import struct
import tempfile
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

from secure_channel import (
    FILE_CHUNK, FILE_DETAILS, FILE_RECEIVED, MessageError, SignedMessage, receive_message, send_data,
)

CHUNK_SIZE = 1024 * 1024  # 1 MB
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB
ID_SIZE = 16


class FileTransferError(Exception):
    """The transfer failed and no file was kept. Start again with a new session."""


class FileDetails(NamedTuple):
    file_id: bytes
    name: str
    size: int
    chunks: int
    sha256: bytes

    def encode(self):
        return json.dumps({"file_id": self.file_id.hex(), "name": self.name, "size": self.size,
                           "chunks": self.chunks, "sha256": self.sha256.hex()}).encode()


class ReceivedFile(NamedTuple):
    path: Path
    details: FileDetails
    evidence: SignedMessage  # the signed details; the hash inside ties them to the file


# ---------- Sending ----------

def send_file(sock, channel, path):
    """Send one file. Return its FileDetails once the receiver confirms it has everything."""
    path = Path(path)
    try:
        with open(path, "rb") as file:
            details = _describe(file, path.name)
            with _ends_session_on_failure(channel):
                send_data(sock, channel, details.encode(), FILE_DETAILS)
                for number in range(1, details.chunks + 1):
                    _stop_if_receiver_failed(sock, channel)
                    data = file.read(_chunk_length(details, number))
                    send_data(sock, channel, encode_chunk(details.file_id, number, data), FILE_CHUNK)
                answer = receive_message(sock, channel)
                if answer.header.kind != FILE_RECEIVED or answer.plaintext != details.file_id + details.sha256:
                    raise FileTransferError("the receiver did not confirm the file")
    except OSError as error:
        raise FileTransferError(f"cannot read {path.name}: {error}") from error
    return details


def _describe(file, name):
    """Read the file once, a chunk at a time, to get its size and hash."""
    check_file_name(name)
    digest, size = hashlib.sha256(), 0
    while data := file.read(CHUNK_SIZE):
        digest.update(data)
        size += len(data)
        if size > MAX_FILE_SIZE:
            raise FileTransferError(f"file is too large: the limit is {MAX_FILE_SIZE} bytes")
    file.seek(0)
    return FileDetails(os.urandom(ID_SIZE), name, size, count_chunks(size), digest.digest())


def encode_chunk(file_id, number, data):
    return file_id + struct.pack("!Q", number) + data


def _stop_if_receiver_failed(sock, channel):
    """Nothing should arrive while we are sending, unless something went wrong."""
    if select.select([sock], [], [], 0)[0]:
        receive_message(sock, channel)  # raises if the server says the receiver has gone
        raise FileTransferError("unexpected message during the transfer")


# ---------- Receiving ----------

def receive_file(sock, channel, folder, max_size=MAX_FILE_SIZE):
    """Wait for one file and save it in folder. Return a ReceivedFile.

    The file gets its real name only after every check has passed.
    If this raises, close sock so that the sender stops too.
    """
    folder = Path(folder)
    with _ends_session_on_failure(channel):
        evidence = _receive_kind(sock, channel, FILE_DETAILS)
        details = read_details(evidence.plaintext, max_size)
        final_path = folder / details.name
        if os.path.lexists(final_path):
            raise FileTransferError(f"{details.name} already exists")

        folder.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_path = tempfile.mkstemp(dir=folder, prefix=".incoming-", suffix=".part")
        try:
            with os.fdopen(descriptor, "wb") as file:
                _receive_chunks(sock, channel, details, file)
            _give_final_name(temporary_path, final_path)
        finally:
            os.unlink(temporary_path)  # after success this removes only the temporary name

        send_data(sock, channel, details.file_id + details.sha256, FILE_RECEIVED)
        return ReceivedFile(final_path, details, evidence)


def _receive_chunks(sock, channel, details, file):
    digest = hashlib.sha256()
    for number in range(1, details.chunks + 1):
        plaintext = _receive_kind(sock, channel, FILE_CHUNK).plaintext
        label, data = plaintext[:ID_SIZE + 8], plaintext[ID_SIZE + 8:]
        if label[:ID_SIZE] != details.file_id:
            raise FileTransferError("chunk belongs to another file")
        if label != encode_chunk(details.file_id, number, b""):
            raise FileTransferError(f"wrong chunk number: expected {number}")
        if len(data) != _chunk_length(details, number):  # so the total size must match too
            raise FileTransferError(f"wrong size: chunk {number}")
        digest.update(data)
        file.write(data)
    if digest.digest() != details.sha256:
        raise FileTransferError("wrong hash: this is not the file the sender described")


def _receive_kind(sock, channel, kind):
    message = receive_message(sock, channel)
    if message.header.kind != kind:
        raise FileTransferError("unexpected type of message")
    return message


def _give_final_name(temporary_path, final_path):
    """Unlike renaming, os.link never overwrites, on Windows, Mac or Linux."""
    try:
        os.link(temporary_path, final_path)
    except FileExistsError as error:
        raise FileTransferError(f"{final_path.name} already exists") from error


# ---------- Checking what the sender tells us ----------

def read_details(plaintext, max_size):
    """The sender is a real department, but its computer could still be hacked or have a bug."""
    try:
        data = json.loads(plaintext)
        details = FileDetails(bytes.fromhex(data["file_id"]), data["name"], data["size"],
                              data["chunks"], bytes.fromhex(data["sha256"]))
    except (KeyError, TypeError, ValueError, RecursionError) as error:
        raise FileTransferError("broken file details") from error
    check_file_name(details.name)
    if type(details.size) is not int or type(details.chunks) is not int or details.size < 0:
        raise FileTransferError("broken file details")
    if details.size > max_size:
        raise FileTransferError(f"file is too large: the limit is {max_size} bytes")
    if details.chunks != count_chunks(details.size):
        raise FileTransferError("wrong number of chunks")
    if len(details.file_id) != ID_SIZE or len(details.sha256) != hashlib.sha256().digest_size:
        raise FileTransferError("broken file details")
    return details


# Windows treats these as devices, with any extension: "NUL.txt" is not a file
RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    device + number for device in ("COM", "LPT") for number in "0123456789¹²³"}


def check_file_name(name):
    """Reject unsafe names. We do not try to repair them."""
    safe = (
        isinstance(name, str)
        and 0 < len(name) <= 200
        and not any(character in '<>:"/\\|?*' for character in name)
        # Control characters, and hidden ones that can make "exe.txt" look like "txt.exe"
        and not any(unicodedata.category(character) in ("Cc", "Cf", "Cs", "Zl", "Zp") for character in name)
        and not name.startswith((".", " "))
        and not name.endswith((".", " "))  # Windows silently removes these
        and name.split(".")[0].rstrip().upper() not in RESERVED_NAMES
    )
    if not safe:
        raise FileTransferError(f"unsafe file name: {name!a:.80}")


# ---------- Small helpers ----------

def count_chunks(size):
    return (size + CHUNK_SIZE - 1) // CHUNK_SIZE  # round up; an empty file has none


def _chunk_length(details, number):
    """Every chunk is full except perhaps the last."""
    return min(CHUNK_SIZE, details.size - (number - 1) * CHUNK_SIZE)


@contextmanager
def _ends_session_on_failure(channel):
    try:
        yield
    except BaseException as error:  # including Ctrl+C
        channel.close()
        if isinstance(error, (MessageError, OSError, ValueError)):
            raise FileTransferError(f"transfer failed: {error}") from error
        raise
