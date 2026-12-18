"""Send a made-up file through the server: python demo_file.py"""
import tempfile
import threading
from pathlib import Path

from certificates import CERTS_DIR, load_certificate
from department import connect_receiver
from file_transfer import receive_file, send_file
from handshake import load_identity
from relay_server import RelayServer
from secure_channel import accept_channel, open_channel, verify_signed_message

if not (CERTS_DIR / "ca.crt").exists():
    raise SystemExit("No certificates yet. Run this first: python certificates.py")

A, B = "Outpatient Department", "Pharmacy"
server = RelayServer(port=0)
threading.Thread(target=server.run, daemon=True).start()

with tempfile.TemporaryDirectory() as folder:
    original = Path(folder, "made_up_prescriptions.csv")
    with open(original, "w", encoding="utf-8", newline="") as file:
        file.write("patient,medicine,dose\n")
        for number in range(80_000):
            file.write(f"Test patient {number:05},amoxicillin,500 mg\n")
    inbox = Path(folder, "pharmacy_inbox")

    with connect_receiver(A, port=server.port) as a_sock, connect_receiver(B, port=server.port) as b_sock:
        a_sock.settimeout(10)
        b_sock.settimeout(10)
        results = {}

        def pharmacy():
            channel = accept_channel(b_sock, load_identity(B), A)
            results["file"] = receive_file(b_sock, channel, inbox)

        thread = threading.Thread(target=pharmacy)
        thread.start()
        channel = open_channel(a_sock, load_identity(A), B)
        details = send_file(a_sock, channel, original)
        thread.join()

    server.close()
    received = results["file"]
    same = received.path.read_bytes() == original.read_bytes()
    header = verify_signed_message(received.evidence, load_certificate(CERTS_DIR / "ca.crt"))
    print(f"\n[{A}] {B} confirmed {details.name}: {details.size:,} bytes in {details.chunks} chunks")
    print(f"[{B}] saved {received.path.name}, signed by {header.sender}")
    print(f"SHA-256: {details.sha256.hex()}")
    print(f"The received file is identical: {same}")
    print("The server passed on every chunk but saw only ciphertext.")
    if not same:
        raise SystemExit(1)
