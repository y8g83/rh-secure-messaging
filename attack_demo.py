"""Attack our own system: each attack on the insecure baseline, then on our protocol.

    python attack_demo.py                  # every attack
    python attack_demo.py --pause          # wait for Enter between attacks, for a live demo
    python attack_demo.py --attack replay  # one attack

The attacker controls RH Application Server, so it can read, change, drop, repeat
and invent messages: the Dolev-Yao attacker. Everything runs on this computer only,
with made-up patient data and certificates made just for the demo.

Evidence is saved in results/attacks/.
"""
import argparse
import base64
import contextlib
import json
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from certificates import create_ca, issue_certificate
from department import connect_receiver, send_message as send_insecure
from framing import recv_frame, send_frame
from handshake import HandshakeError, Identity, Responder
from relay_server import RelayServer
from secure_channel import CONFIRM, MessageError, SecureChannel, accept_channel, open_channel, receive_message, send_message

A, B = "Outpatient Department", "Pharmacy"
SECRET = "Test patient 001: 500 mg amoxicillin"
EVIDENCE = Path(__file__).parent / "results" / "attacks"
WAIT = 5  # seconds before a department gives up waiting


class Result(NamedTuple):
    attack: str
    version: str  # "Insecure baseline" or "Our protocol"
    attacker_did: str
    attack_worked: object  # True, False, or None when the baseline has nothing to attack
    what_happened: str
    seen_by_attacker: str


# ---------- The attacker ----------

class AttackerServer(RelayServer):
    """RH Application Server under the attacker's control.

    Every message passes through deliver(). The attacker keeps a copy, then passes on
    whatever its plan returns: the message, a changed one, two copies or nothing.
    """

    def __init__(self, plan=None):
        super().__init__(port=0)
        self.plan = plan or (lambda server, message: [message])
        self.captured = []

    def deliver(self, message):
        self.captured.append(json.loads(json.dumps(message)))  # a separate copy
        delivered = True
        for out in self.plan(self, message):
            delivered = super().deliver(out) and delivered
        return delivered

    def captured_secure(self):
        return sum(m["type"] == "secure" for m in self.captured)

    def deliver_unchanged(self, message):
        """Inject a message without the plan, for example an old one kept earlier."""
        return super().deliver(message)

    def answer(self, message):
        """Send a message straight back to a department, as if from the other one."""
        with self.lock:
            conn = self.receivers[message["to"]]
            send_lock = self.send_locks[conn]
        with send_lock:
            send_frame(conn, message)


class Lab:
    """The attacker's server, with Outpatient Department and Pharmacy connected."""

    def __init__(self, plan=None):
        self.ca_key, self.ca_cert = create_ca()
        self.a, self.b = (self.identity(name) for name in (A, B))
        self.server = AttackerServer(plan)
        self.server.lab = self  # lets a plan make identities from the same CA
        threading.Thread(target=self.server.run, daemon=True).start()
        self.a_sock, self.b_sock = (connect_receiver(name, port=self.server.port) for name in (A, B))
        for sock in (self.a_sock, self.b_sock):
            sock.settimeout(WAIT)

    def identity(self, name, ca_key=None, private_key=None, cert_from=None):
        key = private_key or Ed25519PrivateKey.generate()
        cert = cert_from.cert if cert_from else issue_certificate(name, key.public_key(), ca_key or self.ca_key)
        return Identity(name, cert, key, self.ca_cert)

    def channels(self):
        """A secure session. Pharmacy answers in the background."""
        result = {}
        thread = threading.Thread(target=lambda: result.update(b=accept_channel(self.b_sock, self.b, A)))
        thread.start()
        a_channel = open_channel(self.a_sock, self.a, B)
        thread.join(WAIT)
        return a_channel, result["b"]

    def handshake_attempt(self):
        """Outpatient Department tries to start a session. Return its error, or None."""
        thread = threading.Thread(target=self._pharmacy_answers, daemon=True)
        thread.start()
        try:
            open_channel(self.a_sock, self.a, B)
            return None
        except (HandshakeError, MessageError, OSError) as error:
            return error
        finally:
            self.b_sock.close()  # stops Pharmacy waiting
            thread.join(WAIT)

    def _pharmacy_answers(self):
        with contextlib.suppress(Exception):  # Pharmacy may be cut off by the attacker
            accept_channel(self.b_sock, self.b, A)

    def close(self):
        for sock in (self.a_sock, self.b_sock):
            sock.close()
        self.server.close()

    def __enter__(self):
        return self

    def __exit__(self, *details):
        self.close()


def preview(text, length=70):
    text = str(text)
    return text if len(text) <= length else text[:length] + "..."


def protected_data(server):
    return [base64.b64decode(m["data"]) for m in server.captured if m["type"] == "secure"]


# ---------- The attacks ----------

def eavesdropping():
    with Lab() as lab:
        send_insecure(A, B, SECRET, port=lab.server.port)
        received = recv_frame(lab.b_sock)["text"]
        seen = [m["text"] for m in lab.server.captured if m["type"] == "message"]
        yield Result("Eavesdropping", "Insecure baseline", "Read every message passing through the server",
                     SECRET in seen, f'Pharmacy received "{received}"', preview(seen[0]))

    with Lab() as lab:
        a_channel, b_channel = lab.channels()
        send_message(lab.a_sock, a_channel, SECRET)
        received = receive_message(lab.b_sock, b_channel).text
        data = protected_data(lab.server)
        found = any(SECRET.encode() in item for item in data)
        yield Result("Eavesdropping", "Our protocol", "Read every message passing through the server",
                     found, f'Pharmacy received "{received}". The attacker saw only ciphertext',
                     preview(lab.server.captured[-1]["data"]))


def changing_a_message():
    def change_text(server, message):
        if message["type"] == "message":
            message = {**message, "text": message["text"].replace("500 mg", "5000 mg")}
        return [message]

    with Lab(change_text) as lab:
        send_insecure(A, B, SECRET, port=lab.server.port)
        received = recv_frame(lab.b_sock)["text"]
        yield Result("Man-in-the-middle: change a message", "Insecure baseline", 'Changed "500 mg" to "5000 mg"',
                     received != SECRET, f'Pharmacy received "{received}" and could not tell', preview(SECRET))

    def flip_one_bit(server, message):
        if message["type"] == "secure" and server.captured_secure() > 1:  # not the handshake confirmation
            data = bytearray(base64.b64decode(message["data"]))
            data[-20] ^= 1
            message = {**message, "data": base64.b64encode(data).decode()}
        return [message]

    with Lab(flip_one_bit) as lab:
        a_channel, b_channel = lab.channels()
        send_message(lab.a_sock, a_channel, SECRET)
        try:
            outcome, worked = f'Pharmacy accepted "{receive_message(lab.b_sock, b_channel).text}"', True
        except MessageError as error:
            outcome, worked = f"Pharmacy rejected it: {error}", False
        yield Result("Man-in-the-middle: change a message", "Our protocol", "Changed one bit of the ciphertext",
                     worked, outcome, preview(lab.server.captured[-1]["data"]))


def swapping_a_key():
    attacker_key = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def swap(server, message):
        if message.get("step") == "hello":
            message = {**message, "public_key": base64.b64encode(attacker_key).decode()}
        return [message]

    yield Result("Man-in-the-middle: swap a key", "Insecure baseline", "Nothing to do: there are no keys",
                 None, "Messages are already readable and changeable without any keys", "-")

    with Lab(swap) as lab:
        error = lab.handshake_attempt()
        yield Result("Man-in-the-middle: swap a key", "Our protocol",
                     "Put its own X25519 public key into Outpatient Department's hello",
                     error is None, f"Outpatient Department stopped: {error}" if error else "Session started",
                     f"public key {attacker_key.hex()[:32]}...")


def fake_certificate():
    yield Result("Man-in-the-middle: fake certificate", "Insecure baseline",
                 "Nothing to do: there are no certificates", None,
                 "Anyone can claim to be Pharmacy, see 'Pretending to be a department'", "-")

    fake_ca_key, _ = create_ca()
    with Lab(answer_as(lambda lab: lab.identity(B, ca_key=fake_ca_key))) as lab:
        error = lab.handshake_attempt()
        yield Result("Man-in-the-middle: fake certificate", "Our protocol",
                     "Answered as Pharmacy with a certificate from its own fake CA",
                     error is None, f"Outpatient Department stopped: {error}" if error else "Session started",
                     "the hello from Outpatient Department")


def pretending():
    with Lab() as lab:
        send_insecure(B, A, "Prescription ready. Send the patient's full record.", port=lab.server.port)
        received = recv_frame(lab.a_sock)
        yield Result("Pretending to be a department", "Insecure baseline",
                     'Sent a message to Outpatient Department, claiming to be "Pharmacy"', received["from"] == B,
                     f'Outpatient Department accepted it as from {received["from"]}', preview(received["text"]))

    # The attacker has Pharmacy's real certificate, which is public, but not its private key
    with Lab(answer_as(lambda lab: lab.identity(B, cert_from=lab.b))) as lab:
        error = lab.handshake_attempt()
        yield Result("Pretending to be a department", "Our protocol",
                     "Answered as Pharmacy with Pharmacy's real certificate, but without its private key",
                     error is None, f"Outpatient Department stopped: {error}" if error else "Session started",
                     "the hello from Outpatient Department")


def answer_as(make_identity):
    """A plan that stops the real Pharmacy hearing anything and plays a fake Pharmacy.

    If Outpatient Department accepted the fake, the attacker would finish the whole
    handshake and send the encrypted confirmation, so the session would really start.
    """
    fake = {}

    def plan(server, message):
        step = message.get("step")
        if step == "hello":
            fake["side"] = Responder(make_identity(server.lab), A)
            server.answer(fake["side"].reply(message))
            return []
        if step == "finish" and "side" in fake:
            channel = SecureChannel(fake["side"].identity, fake["side"].finish(message))
            server.answer({"type": "secure", "to": A,
                           "data": base64.b64encode(channel.encrypt(b"", CONFIRM)).decode()})
            return []
        return [message]
    return plan


def replay():
    def twice(server, message):
        return [message, message] if message["type"] == "message" else [message]

    with Lab(twice) as lab:
        send_insecure(A, B, SECRET, port=lab.server.port)
        received = [recv_frame(lab.b_sock)["text"] for _ in range(2)]
        yield Result("Replay", "Insecure baseline", "Sent the same message to Pharmacy twice",
                     received == [SECRET, SECRET], "Pharmacy accepted both copies, so the dose could be given twice",
                     preview(SECRET))

    def twice_after_handshake(server, message):
        return [message, message] if message["type"] == "secure" and server.captured_secure() > 1 else [message]

    with Lab(twice_after_handshake) as lab:
        a_channel, b_channel = lab.channels()
        send_message(lab.a_sock, a_channel, SECRET)
        first = receive_message(lab.b_sock, b_channel).text
        try:
            outcome, worked = f'Pharmacy accepted the copy too: "{receive_message(lab.b_sock, b_channel).text}"', True
        except MessageError as error:
            outcome, worked = f'Pharmacy accepted the first ("{first}") and rejected the copy: {error}', False
        yield Result("Replay", "Our protocol", "Sent the same protected message to Pharmacy twice",
                     worked, outcome, preview(lab.server.captured[-1]["data"]))

        # The same old message again, into a new session
        old = lab.server.captured[-1]
        a_channel, b_channel = lab.channels()
        lab.server.deliver_unchanged(old)
        try:
            outcome, worked = f'Pharmacy accepted it: "{receive_message(lab.b_sock, b_channel).text}"', True
        except MessageError as error:
            outcome, worked = f"Pharmacy rejected it: {error}", False
        yield Result("Replay", "Our protocol", "Sent the old message again, in a new session",
                     worked, outcome, preview(old["data"]))


ATTACKS = {
    "eavesdropping": eavesdropping,
    "change": changing_a_message,
    "key-swap": swapping_a_key,
    "fake-certificate": fake_certificate,
    "pretend": pretending,
    "replay": replay,
}


# ---------- Showing and saving the results ----------

def show(result):
    verdict = {True: "ATTACK WORKED", False: "ATTACK STOPPED", None: "NOTHING TO ATTACK"}[result.attack_worked]
    print(f"\n  [{result.version}]  {verdict}")
    print(f"    Attacker: {result.attacker_did}")
    print(f"    Result:   {result.what_happened}")
    print(f"    Attacker saw: {result.seen_by_attacker}")


def save(results, folder):
    folder.mkdir(parents=True, exist_ok=True)
    when = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with open(folder / "attack_log.jsonl", "w", encoding="utf-8") as file:
        for result in results:
            file.write(json.dumps({"time_utc": when, **result._asdict()}, ensure_ascii=False) + "\n")
    rows = "\n".join(f"| {r.attack} | {r.version} | {r.attacker_did} | "
                     f"{ {True: '**Worked**', False: 'Stopped', None: 'Not needed'}[r.attack_worked]} | {r.what_happened} |" for r in results)
    (folder / "evidence.md").write_text(f"""# Attack evidence

Made by `attack_demo.py` on {when} (UTC). Every row comes from a real run on one computer,
with made-up data. The attacker controlled RH Application Server.

| Attack | Version | What the attacker did | Result | What happened |
|---|---|---|---|---|
{rows}

What the attacker saw in each case is in `attack_log.jsonl`.
""", encoding="utf-8")


def run(names, pause=False, folder=EVIDENCE, quiet_server=True):
    results = []
    for number, name in enumerate(names, 1):
        attack = ATTACKS[name]
        print(f"\n=== {number}. {attack.__name__.replace('_', ' ').capitalize()} ===")
        with open(os.devnull, "w") as nowhere, contextlib.redirect_stdout(nowhere if quiet_server else sys.stdout):
            found = list(attack())
        for result in found:
            show(result)
        results += found
        if pause and number < len(names):
            input("\nPress Enter for the next attack...")
    save(results, folder)
    worked = [r for r in results if r.version == "Our protocol" and r.attack_worked]
    print(f"\nAttacks that worked on our protocol: {len(worked)} of "
          f"{sum(r.version == 'Our protocol' for r in results)}. Evidence saved in {folder}")
    return results


def main():
    parser = argparse.ArgumentParser(description="Attack our own system, on this computer only.")
    parser.add_argument("--attack", choices=ATTACKS, help="run only this attack")
    parser.add_argument("--pause", action="store_true", help="wait for Enter between attacks")
    parser.add_argument("--show-server", action="store_true", help="also print what the server prints")
    args = parser.parse_args()
    results = run([args.attack] if args.attack else list(ATTACKS), args.pause, quiet_server=not args.show_server)
    if any(r.version == "Our protocol" and r.attack_worked for r in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
