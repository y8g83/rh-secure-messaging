"""Run the whole baseline in one go: python demo.py"""
import threading

from department import connect_receiver, send_message
from framing import recv_frame
from relay_server import RelayServer

server = RelayServer(port=0)  # 0 = any free port
threading.Thread(target=server.run, daemon=True).start()

with connect_receiver("Pharmacy", port=server.port) as pharmacy:
    send_message("Outpatient Department", "Pharmacy",
                 "Test patient 001: 500 mg amoxicillin", port=server.port)
    message = recv_frame(pharmacy)
    print(f"[Pharmacy] from {message['from']}: {message['text']}")

server.close()
print("\nThe message arrived, but the server could read it. That is what we fix next.")
