# RH Secure Messaging (CSC-44108 group project)

**Status: phase 3 of 7.** One department can send a text message to another
through RH Application Server. Two departments can also prove who they are with
certificates from the RH certificate authority (CA) and agree secret keys.

**Messaging is still insecure on purpose.** There is no encryption or identity
check, because messages do not use the agreed keys until phase 4. We keep it
so Step 4 can show each attack working before we show our protocol stopping it.
Use made-up patient data only.

## Run it

Needs Python 3.8 or newer. If `python` is not found, use `python3`.

Set up once:

    python -m venv .venv
    .venv\Scripts\activate              # Windows
    source .venv/bin/activate           # Mac or Linux
    pip install -r requirements.txt

In each new terminal, run the activate line again. Then:

    python demo.py              # the insecure baseline in one go
    python certificates.py      # create the CA and department certificates (once)
    python demo_handshake.py    # one key exchange through the server
    python -m unittest -v       # tests

Or use three terminals:

    python relay_server.py
    python department.py receive "Pharmacy"
    python department.py send "Outpatient Department" "Pharmacy" "Hello"

## Files

| File | What it does |
|---|---|
| `framing.py` | Sends and receives whole messages over TCP |
| `relay_server.py` | RH Application Server: passes messages on |
| `department.py` | A department that sends or receives |
| `demo.py` | Runs everything at once |
| `certificates.py` | Creates the CA and department certificates, and verifies them |
| `handshake.py` | The key exchange between two departments |
| `demo_handshake.py` | Runs one key exchange through the server |
| `test_baseline.py` | Tests for the baseline |
| `test_certificates.py` | Tests for the certificates |
| `test_handshake.py` | Tests for the key exchange, including attacks |
| `requirements.txt` | The library to install |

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

- A finishes first, so A cannot tell whether B received `finish`. The first
  encrypted reply in phase 4 will show that.
- The server can still block messages, and can see who talks to whom.
- Anyone can register under any name at the server. They cannot pass the
  handshake, but they can stop messages reaching the real department.
- A stolen department key can be used to pretend to be that department until
  its certificate expires.
- X25519 and Ed25519 would not resist a large future quantum computer.

## What's done and what's left

| Phase | Work | Owner | Status |
|---|---|---|---|
| 1 | Insecure baseline | Mariam | Done |
| 2 | RH certificate authority and department certificates | Mariam | Done |
| 3 | Key exchange | | Done |
| 4 | Encryption, signatures and replay protection | | To do |
| 5 | Large files | | To do |
| 6 | More tests, plus time and memory measurements | | To do |
| 7 | Eavesdropping, man-in-the-middle and replay attacks | | To do |

Can start now, without waiting for the code: Step 1 (security challenges),
Step 2 (attacker model and assets) and the fun activity.

## Proposed design (to agree together before phase 4)

| Decision | Proposal |
|---|---|
| Trust | RH certificate authority issues a certificate to each department |
| Key exchange | Signed ephemeral X25519, then HKDF-SHA256 |
| Encryption | AES-256-GCM |
| Signatures | Ed25519 on every message |
| Replay protection | Session ID and sequence number |
| Files | Numbered 1 MB chunks |
| Code | Python with the `cryptography` library |
