"""Run one key exchange through the server: python demo_handshake.py"""
import threading

from certificates import CERTS_DIR
from department import connect_receiver
from handshake import accept_handshake, load_identity, start_handshake
from relay_server import RelayServer

if not (CERTS_DIR / "ca.crt").exists():
    raise SystemExit("No certificates yet. Run this first: python certificates.py")

A, B = "Outpatient Department", "Pharmacy"
server = RelayServer(port=0)
threading.Thread(target=server.run, daemon=True).start()

with connect_receiver(A, port=server.port) as a_sock, connect_receiver(B, port=server.port) as b_sock:
    a_sock.settimeout(10)
    b_sock.settimeout(10)
    results = {}
    thread = threading.Thread(
        target=lambda: results.update(b=accept_handshake(b_sock, load_identity(B), A)))
    thread.start()
    a = start_handshake(a_sock, load_identity(A), B)
    thread.join()
    b = results["b"]

server.close()
match = a.session_id == b.session_id and a.send_key == b.receive_key and a.receive_key == b.send_key
print(f"\n[{A}] verified {a.peer_name}, session {a.session_id.hex()}")
print(f"[{B}] verified {b.peer_name}, session {b.session_id.hex()}")
print(f"Both sides have the same keys: {match} (the keys are never printed)")
if not match:
    raise SystemExit(1)
