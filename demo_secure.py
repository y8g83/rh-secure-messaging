"""Protected messages through the server: python demo_secure.py"""
import threading

from certificates import CERTS_DIR, load_certificate
from department import connect_receiver
from handshake import load_identity
from relay_server import RelayServer
from secure_channel import (
    SignedMessage, accept_channel, open_channel, receive_message, send_message, verify_signed_message,
)

if not (CERTS_DIR / "ca.crt").exists():
    raise SystemExit("No certificates yet. Run this first: python certificates.py")

A, B = "Outpatient Department", "Pharmacy"
server = RelayServer(port=0)
threading.Thread(target=server.run, daemon=True).start()

with connect_receiver(A, port=server.port) as a_sock, connect_receiver(B, port=server.port) as b_sock:
    a_sock.settimeout(10)
    b_sock.settimeout(10)
    results = {}
    thread = threading.Thread(target=lambda: results.update(b=accept_channel(b_sock, load_identity(B), A)))
    thread.start()
    a = open_channel(a_sock, load_identity(A), B)
    thread.join()
    b = results["b"]
    print(f"[{A}] handshake confirmed by {B}'s encrypted reply\n")

    send_message(a_sock, a, "Test patient 001: 500 mg amoxicillin")
    received = receive_message(b_sock, b)
    print(f"[{B}] from {received.header.sender}: {received.text}\n")

    send_message(b_sock, b, "Test patient 001: ready to collect")
    answer = receive_message(a_sock, a)
    print(f"[{A}] from {answer.header.sender}: {answer.text}\n")

server.close()

# Later, anyone with the CA certificate can check the saved message
saved = SignedMessage.from_json(received.to_json())
header = verify_signed_message(saved, load_certificate(CERTS_DIR / "ca.crt"))
print(f"Evidence checked: {header.sender} signed this message to {header.receiver}.")
print("The server passed on every message but saw only ciphertext.")
