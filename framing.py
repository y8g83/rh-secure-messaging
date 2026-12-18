"""Message framing: 4-byte length, then that many bytes of JSON.

TCP is a stream of bytes, so one recv() may return only part of a message.
Sending the length first tells the receiver exactly how much to read.
"""
import json
import struct

MAX_FRAME = 2 * 1024 * 1024  # 2 MB, so a bad length cannot use up all memory


def send_frame(sock, message):
    data = json.dumps(message).encode("utf-8")
    if len(data) > MAX_FRAME:
        raise ValueError("message is too large")
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_frame(sock):
    """Return the next message, or None if the other side closed."""
    header = _recv_exactly(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack("!I", header)
    if length > MAX_FRAME:
        raise ValueError("frame is too large")
    data = _recv_exactly(sock, length)
    if data is None:
        raise ConnectionError("connection closed in the middle of a message")
    return json.loads(data.decode("utf-8"))


def _recv_exactly(sock, count):
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            if data:
                raise ConnectionError("connection closed in the middle of a message")
            return None
        data += part
    return data
