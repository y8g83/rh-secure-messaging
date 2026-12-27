# RH Secure Messaging (CSC-44108 group project)

**Status: all 7 phases of code done.** There are two ways for one department to send to
another through RH Application Server:

- **Secure** (`secure_channel.py` and `file_transfer.py`): the departments prove
  who they are, agree keys, then send encrypted and signed messages and files.
- **Insecure on purpose** (`department.py`): no encryption or identity check.
  We keep it so Step 4 can show each attack working before we show our protocol
  stopping it.

Use made-up patient data only.

## Start here

### 1. Set up (once)

You need Python 3.8 or newer from python.org (we tested with 3.12) and an
internet connection. Open a terminal **in this folder**.

Windows (PowerShell):

    python -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements.txt
    python certificates.py

Mac:

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    python certificates.py

The last line creates your own test certificates in `certs/`. Never share or
commit that folder: it contains private keys.

In each new terminal, run the `activate` line again. If Windows says running
scripts is disabled, skip `activate` and write `.venv\Scripts\python` instead of
`python`, for example `.venv\Scripts\python -m pip install -r requirements.txt`.

### 2. Run the demos

    python demo.py              # insecure baseline: the server reads the message
    python demo_handshake.py    # two departments agree secret keys
    python demo_secure.py       # protected messages: the server sees only ciphertext
    python demo_file.py         # a protected 3 MB file
    python attack_demo.py       # every attack, on the baseline and on our protocol

The insecure baseline also works in three terminals:

    python relay_server.py
    python department.py receive "Pharmacy"
    python department.py send "Outpatient Department" "Pharmacy" "Hello"

### 3. Run the tests

    python -m unittest                         # everything, about 15 seconds
    python -m unittest -v test_file_transfer   # one file, with test names

The last line should say `OK`. Lines from the server such as "connection
dropped" are normal, because some tests break connections on purpose.

### 4. Run the measurements

    python benchmark.py --quick    # a short check, saved in results/quick/
    python benchmark.py            # the full run, about a minute, saved in results/

Close other programs first and do not use the computer until it finishes. The full
run **replaces** the results in `results/`. Use `--output some_folder` to keep both,
for example to compare computers. Do not use numbers from `--quick` in the report.

### 5. What each file does

| File | What it does |
|---|---|
| `framing.py` | Sends and receives whole messages over TCP |
| `relay_server.py` | RH Application Server: passes messages on |
| `department.py` | Department names, connecting, and the insecure baseline |
| `certificates.py` | Creates the CA and department certificates, and verifies them |
| `handshake.py` | The key exchange between two departments |
| `secure_channel.py` | Encrypts, signs and checks messages, and verifies saved ones |
| `file_transfer.py` | Sends and receives files over the secure channel |
| `demo*.py` | The four demos above |
| `attack_demo.py` | Attacks the baseline and our protocol, and saves the evidence |
| `benchmark.py` | Measures time and memory |
| `results/` | Measurements, graphs and attack evidence. Start with [summary.md](results/summary.md) and [attacks/evidence.md](results/attacks/evidence.md) |
| [PROTOCOL.md](PROTOCOL.md) | Diagrams, message format and the design choices to justify |
| `test_*.py` | Tests for each part, including attacks |
| `requirements.txt` | The libraries to install |

### 6. Which functions to use

| To do this | Use |
|---|---|
| Start a server | `RelayServer(port=0)`, then `run()` in a thread. Read `.port` |
| Connect a department | `connect_receiver(name, port=...)`, then `sock.settimeout(10)` |
| Load its certificate and key | `load_identity(name)` |
| Start or answer a session | `open_channel(sock, identity, peer)` and `accept_channel(sock, identity, peer)` |
| Send or receive a message | `send_message(sock, channel, text)` and `receive_message(sock, channel)` |
| Send or receive a file | `send_file(sock, channel, path)` and `receive_file(sock, channel, folder)` |
| Check saved evidence | `verify_signed_message(message, ca_cert)` |
| Send without protection | `send_message(sender, receiver, text, port=...)` from `department.py` |

The two sides wait for each other, so run one of them in a thread.
`demo_secure.py` and `demo_file.py` are short examples to copy.

## What is left for the report

This follows our group's task plan (16 December 2026). Check it against
the assignment brief itself. **Deadline: 1 pm, Tuesday 12
January 2027.**

### Phase 6: time and memory (Step 3, tasks 5.6 to 5.9)

Done: `benchmark.py`, the results and the graphs. Every measurement was warmed up and
timed 30 times. [results/summary.md](results/summary.md) lists the computer used, how
each thing was measured, and what the memory tool cannot see.

Still for the group to write:

- what the numbers show: the cost of security, how much slower keys and signatures are
  than AES, and how time grows with file size
- the "Reason" and "Source" columns in [PROTOCOL.md](PROTOCOL.md)

Not everything favours our choices, so report both sides. RSA-3072 is faster than Ed25519
at verifying, and at signing 1 MB or more.

Extra tests still worth adding: several secure sessions at once, a department that stops
answering during a handshake or file, a certificate that expires during a session, and
running everything on a Mac. To add a test, use `ChannelCase` in `test_secure_channel.py`
or `FileCase` in `test_file_transfer.py`. They set up certificates and a session for you.

### Phase 7: the attacks (Step 4, tasks 6.2 to 6.7)

Done: `attack_demo.py` and its tests. The attacker controls RH Application Server, so
it can read, change, drop, repeat and invent messages. Every attack works on the
baseline and fails on our protocol. Each run saves
[results/attacks/evidence.md](results/attacks/evidence.md) and `attack_log.jsonl`.

    python attack_demo.py --pause                # for the presentation: Enter between attacks
    python attack_demo.py --attack replay        # one attack
    python attack_demo.py --show-server          # also show what the server prints

| Attack | Baseline | Our protocol |
|---|---|---|
| Eavesdropping | The server reads the message | The server sees only ciphertext |
| Man-in-the-middle: change a message | "500 mg" becomes "5000 mg" and is accepted | Rejected: bad GCM tag |
| Man-in-the-middle: swap a key | No keys to swap | Rejected: bad handshake signature |
| Man-in-the-middle: fake certificate | No certificates | Rejected: not signed by the RH CA |
| Pretending to be a department | Accepted as from Pharmacy | Rejected: bad signature, because the attacker lacks the private key |
| Replay | Accepted twice | Rejected: wrong sequence number, or wrong session |

When a test removed the handshake signature check, the fake Pharmacy was still stopped,
by the signature on each message: two layers of protection.

Still for the group to do:

- screenshots of `python attack_demo.py --pause --show-server`, before and after
- a Wireshark capture of the loopback interface during `python demo.py` (readable) and
  `python demo_secure.py` (only ciphertext)
- a screen recording of the demo, in case the live version fails
- about 500 words for the report

Attack only your own computer, with made-up data.

## Certificates

A certificate says "this public key belongs to this department", signed by the
RH CA. `python certificates.py` saves them in `certs/`:

| File | Secret? | What it is |
|---|---|---|
| `ca.crt` | No | CA certificate, used to check all the others |
| `ca.key` | **Yes** | CA private key, used to sign certificates |
| `pharmacy.crt` | No | A department's certificate (one for each department) |
| `pharmacy.key` | **Yes** | That department's private key |

`verify_certificate()` returns the department's public key only if the
certificate:

1. was signed by the RH CA
2. is in date, and so is the CA
3. has the name of the department we expect
4. is a department certificate with an Ed25519 key

Otherwise it raises `CertificateError`.

**Never commit private keys.** Git ignores `certs/`, `*.key` and `*.pem`. Each
person creates their own set, and sets from different computers do not trust
each other. To start again, delete `certs/` and run the command again.

Limits: the private key files are not password protected, and a certificate
cannot be cancelled (revoked) before it expires.

## Key exchange

Department A starts and department B answers. The server passes on three messages:

| Message | Direction | Contents |
|---|---|---|
| `hello` | A to B | A's certificate, new X25519 public key, random nonce |
| `reply` | B to A | B's certificate, new X25519 public key, random nonce, signature |
| `finish` | A to B | A's signature |

1. Each side checks the other's certificate and that it has the expected name.
2. Each side signs the transcript: both names, roles, certificates, public keys
   and nonces, plus the signer's own role. Any change makes the signature wrong.
3. Only after checking the other side's signature does each side combine the
   X25519 keys into a shared secret.
4. HKDF-SHA256 turns the secret and the transcript hash into an AES-256 key for
   A to B, another for B to A, and a session ID. The session ID is not secret.

Every session uses new X25519 keys and nonces, so replayed messages fail, and
stealing a department's certificate key later does not reveal old session keys.

Limits:

- A finishes first, so A cannot tell whether B received `finish`. B's first
  encrypted message shows that (see below).
- The server can still block messages, and can see who talks to whom.
- Anyone can register under any name at the server. They cannot pass the
  handshake, but they can stop messages reaching the real department.
- A stolen department key can be used to pretend to be that department until
  its certificate expires.
- X25519 and Ed25519 would not resist a large future quantum computer.

## Protected messages

Format, in order:

| Part | Field | Bytes | Encrypted? |
|---|---|---|---|
| Header | Version (1) | 1 | No |
| Header | Type (1 = confirmation, 2 = text, 3 to 5 = files) | 1 | No |
| Header | Session ID | 16 | No |
| Header | Sender: length, then name | 1 + name | No |
| Header | Receiver: length, then name | 1 + name | No |
| Header | Sequence number | 8 | No |
| Body | Ed25519 signature | 64 | Yes |
| Body | Message | any, up to 1 MB | Yes |
| Tag | AES-GCM tag | 16 | |

The header is readable but cannot be changed, because it is the GCM associated
data and is also signed.

**Overhead: 108 bytes plus the two names.** Outpatient Department to Pharmacy
is 108 + 21 + 8 = 137 bytes. It is 134 to 149 bytes for our departments. The
nonce adds nothing, because it is not sent.

We then send this as base64 inside JSON, which adds about a third. Measured
from Outpatient Department to Pharmacy:

| Message | Protected | Sent over the network |
|---|---|---|
| 36 | 173 | 284 |
| 1,000 | 1,137 | 1,568 |
| 1,048,576 (1 MB) | 1,048,713 | 1,398,336 |

How it works:

- **Keys:** each direction has its own AES-256 key.
- **Nonce:** the 96-bit nonce is the sequence number. Each number is used once
  per key, and a session cannot be used for two channels, so no nonce repeats.
- **Signature:** covers the label `RH message signature`, the header and the
  message. Handshake signatures have a different label.
- **Receiving:** the version, type, session, names and next sequence number must
  be right, then the tag, then the signature. Only then does the expected number
  go up, so a rejected message does not stop the next valid one.
- **Confirming the handshake:** B sends an encrypted confirmation straight after
  the handshake. `open_channel()` returns only after A has checked it.
- **Evidence:** the receiver gets a `SignedMessage`, which can be saved with
  `to_json()`. Anyone with `ca.crt` can check it later with
  `verify_signed_message()`.

Limits:

- If a message is lost, later ones are rejected and a new session is needed.
- The receiver cannot tell if the server dropped the last messages.
- The server can see the header and the message size, and can block messages.
- Saved evidence contains the readable message, so it must be stored safely.
- The sender signs no time. `received_at` is the receiver's own clock, so
  evidence does not prove when a message was sent.
- Evidence is only as trustworthy as the CA and the sender's private key. Anyone
  who steals either can create false evidence.
- One set of keys is used for a whole session, so stealing them from a running
  computer exposes every message in that session.

## File transfer

Each step is one protected message, as described above:

| Type | Direction | Contents |
|---|---|---|
| 3, details | Sender to receiver | File ID, name, size, number of chunks, SHA-256 hash |
| 4, chunk | Sender to receiver | File ID (16 bytes), chunk number (8 bytes), up to 1 MB of the file |
| 5, received | Receiver to sender | File ID and hash, sent once the file is saved |

- **Memory:** both sides read and write one chunk at a time.
- **No partial files:** chunks go into a temporary `.incoming-….part` file. It
  gets its real name only when every chunk has arrived and the size and hash
  match. Otherwise it is deleted.
- **File names:** unsafe names are rejected, not repaired. This covers folder
  paths, Windows device names such as `NUL`, hidden characters, and names that
  start or end with a dot or space. Existing files are never overwritten.
- **Largest file:** 100 MB (`MAX_FILE_SIZE`), checked before any chunk is sent.
- **Failure:** both functions raise `FileTransferError` and end the session.
  Close the receiver's socket so the sender stops too, then start a new session.
- **Evidence:** `receive_file()` also returns the signed details. They contain
  the hash, so they show who sent exactly that file.

Limits:

- A failed transfer starts again from the beginning.
- If only the final "received" message is lost, the sender sees an error although
  the file was saved. Sending it again then fails with "already exists".
- Anyone who can reach the server can send rubbish to a department and so stop a
  transfer. They cannot change or read the file.
- A slow receiver delays everyone sending to it, but not other departments.
- Contents are not checked for viruses.
- Received files are saved unencrypted.
- If the computer loses power during a transfer, a `.part` file can be left.
- The inbox must be on a normal drive (NTFS, Mac or Linux). Some USB drives
  (FAT or exFAT) do not support the safe naming step, so saving there fails.

## What's done and what's left

| Phase | Work | Owner | Status |
|---|---|---|---|
| 1 | Insecure baseline | Mariam | Done |
| 2 | RH certificate authority and department certificates | Mariam | Done |
| 3 | Key exchange | Mariam | Done |
| 4 | Encryption, signatures and replay protection | Mariam | Done |
| 5 | Large files | Mariam | Done |
| 6 | More tests, plus time and memory measurements | Mariam | Done |
| 7 | Eavesdropping, man-in-the-middle and replay attacks | | Done |

Not code, but still needed:

- **Can start now:** Step 1 (security challenges), Step 2 (attacker model and
  assets) and the fun activity.
- **Step 3 write-up:** complete the "Reason" and "Source" columns in
  [PROTOCOL.md](PROTOCOL.md), including a source for each key size. The protocol and
  message format diagrams are there too.
- **Step 5 (security analysis):** start from the "Limits" lists above.
- **Design review:** everyone should be able to explain the design, because
  presentation questions can go to anyone.
- **Report and presentation:** see the task plan.

## Design

Every design choice is listed in [PROTOCOL.md](PROTOCOL.md).
