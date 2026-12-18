"""RH Application Server: passes messages between departments.

INSECURE BASELINE: it can read every "message" and checks nobody's identity.
It also passes on "handshake" messages (public values only) and "secure"
messages (encrypted, so it cannot read them).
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
        self.send_locks = {}  # connection -> the lock for sending on it
        # Protects the two dictionaries. Never held while sending, because one
        # slow department would then delay everyone.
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
        with self.lock:
            self.send_locks[conn] = threading.Lock()
        try:
            with conn:
                while (message := recv_frame(conn)) is not None:
                    if message["type"] == "register":
                        name = message["name"]
                        # Hold the send lock throughout, so "ok" is the first thing it gets
                        with self.send_locks[conn]:
                            with self.lock:
                                self.receivers[name] = conn
                            send_frame(conn, {"type": "status", "ok": True})
                        print(f"[RH Application Server] {name} is online")
                    elif message["type"] == "message":
                        self.forward(conn, message)
                    elif message["type"] == "handshake":
                        print(f"[RH Application Server] passing on a handshake message to {message['to']!a}")
                        self.forward_quietly(conn, message)
                    elif message["type"] == "secure":
                        print(f"[RH Application Server] cannot read: {message['data'][-40:]!a}")
                        self.forward_quietly(conn, message)
        except (OSError, ValueError, KeyError) as error:
            print(f"[RH Application Server] connection dropped: {error}")
        finally:
            with self.lock:
                if self.receivers.get(name) is conn:
                    del self.receivers[name]
                del self.send_locks[conn]

    def forward(self, sender, message):
        print(f"[RH Application Server] can read: {message['text']!a}")
        self.send_status(sender, self.deliver(message))

    def forward_quietly(self, sender, message):
        # Reply only on failure. The sender may be waiting for the other department's
        # answer on this same connection, so an extra "ok" would get in the way.
        if not self.deliver(message):
            self.send_status(sender, False)

    def send_status(self, conn, ok):
        with self.send_locks[conn]:
            send_frame(conn, {"type": "status", "ok": ok})

    def deliver(self, message):
        """Pass a message on. Return False if the receiver is offline."""
        with self.lock:
            receiver = self.receivers.get(message["to"])
            if receiver is None:
                return False
            send_lock = self.send_locks[receiver]
        try:
            with send_lock:  # one message at a time to each receiver
                send_frame(receiver, message)
            return True
        except OSError:
            return False


if __name__ == "__main__":
    server = RelayServer()
    print(f"[RH Application Server] listening on {HOST}:{server.port}")
    try:
        server.run()
    except KeyboardInterrupt:
        server.close()
