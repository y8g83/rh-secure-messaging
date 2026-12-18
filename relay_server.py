"""RH Application Server: passes messages between departments.

INSECURE BASELINE: it can read every message and checks nobody's identity.
"""
import socket
import threading

from framing import recv_frame, send_frame

HOST, PORT = "127.0.0.1", 5050


class RelayServer:
    def __init__(self, host=HOST, port=PORT):
        self.listener = socket.create_server((host, port))
        self.port = self.listener.getsockname()[1]
        self.receivers = {}  # department name -> its connection
        self.lock = threading.Lock()

    def run(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:  # the listener was closed
                return
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def close(self):
        self.listener.close()

    def handle(self, conn):
        name = None
        try:
            with conn:
                while (message := recv_frame(conn)) is not None:
                    if message["type"] == "register":
                        name = message["name"]
                        with self.lock:
                            self.receivers[name] = conn
                            send_frame(conn, {"type": "status", "ok": True})
                        print(f"[RH Application Server] {name} is online")
                    elif message["type"] == "message":
                        self.forward(conn, message)
        except (OSError, ValueError, KeyError) as error:
            print(f"[RH Application Server] connection dropped: {error}")
        finally:
            with self.lock:
                if self.receivers.get(name) is conn:
                    del self.receivers[name]

    def forward(self, sender, message):
        print(f"[RH Application Server] can read: {message['text']!a}")
        with self.lock:
            receiver = self.receivers.get(message["to"])
            delivered = False
            if receiver is not None:
                try:
                    send_frame(receiver, message)
                    delivered = True
                except OSError:
                    pass
        send_frame(sender, {"type": "status", "ok": delivered})


if __name__ == "__main__":
    server = RelayServer()
    print(f"[RH Application Server] listening on {HOST}:{server.port}")
    try:
        server.run()
    except KeyboardInterrupt:
        server.close()
