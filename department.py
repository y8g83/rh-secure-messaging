"""A department that sends or receives messages.

INSECURE BASELINE: plaintext, and a sender can claim to be any department.
"""
import argparse
import socket

from framing import recv_frame, send_frame
from relay_server import HOST, PORT

# Names exactly as in Figure 1 of the brief
DEPARTMENTS = [
    "Outpatient Department",
    "Inpatient Department",
    "Pharmacy",
    "Finance Department",
]


def connect_receiver(name, host=HOST, port=PORT):
    sock = socket.create_connection((host, port))
    send_frame(sock, {"type": "register", "name": name})
    recv_frame(sock)  # wait until the server confirms
    return sock


def send_message(sender, receiver, text, host=HOST, port=PORT):
    """Send one message. Return True if the server delivered it."""
    with socket.create_connection((host, port)) as sock:
        send_frame(sock, {"type": "message", "from": sender, "to": receiver, "text": text})
        reply = recv_frame(sock)
        return reply is not None and reply["ok"]


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    receive = commands.add_parser("receive")
    receive.add_argument("name", choices=DEPARTMENTS)
    send = commands.add_parser("send")
    send.add_argument("sender", choices=DEPARTMENTS)
    send.add_argument("receiver", choices=DEPARTMENTS)
    send.add_argument("text")
    args = parser.parse_args()

    if args.command == "send":
        ok = send_message(args.sender, args.receiver, args.text)
        print("Delivered" if ok else f"Not delivered: {args.receiver} is offline")
        return

    with connect_receiver(args.name) as sock:
        print(f"[{args.name}] waiting for messages (Ctrl+C to stop)")
        try:
            while (message := recv_frame(sock)) is not None:
                print(f"[{args.name}] from {message['from']}: {message['text']}")
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
