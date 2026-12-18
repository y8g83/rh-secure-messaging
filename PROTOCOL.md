# Protocol

This describes what the code does. It uses the names from Figure 1 of the brief:
Outpatient Department starts, Pharmacy answers, and RH Application Server passes
messages between them. Any two departments work the same way.

| Part | Code |
|---|---|
| Certificates | `certificates.py` |
| Handshake | `handshake.py` |
| Secure messages | `secure_channel.py` |
| Files | `file_transfer.py` |
| Passing messages on | `relay_server.py` |

## Sequence diagram

Both departments already have their own Ed25519 private key, their certificate and
a trusted copy of the RH Certificate Authority's certificate.

```mermaid
sequenceDiagram
    autonumber
    participant O as Outpatient Department
    participant S as RH Application Server
    participant P as Pharmacy

    Note over O,P: Handshake
    Note over O: Make a new X25519 key pair<br/>and a random 32-byte nonce
    O->>S: hello: certificate O, X25519 public key O, nonce O
    S->>P: hello (passed on)
    Note over P: Check certificate O: signed by the RH CA,<br/>in date, right name, Ed25519 key
    Note over P: Make a new X25519 key pair and nonce.<br/>Sign the transcript as responder
    P->>S: reply: certificate P, X25519 public key P, nonce P, signature P
    S->>O: reply (passed on)
    Note over O: Check certificate P, then signature P
    Note over O: X25519 shared secret, then HKDF-SHA256:<br/>key O to P, key P to O, session ID
    Note over O: Sign the transcript as initiator
    O->>S: finish: signature O
    S->>P: finish (passed on)
    Note over P: Check signature O, then make the same<br/>two keys and session ID
    P->>S: secure message 0, type confirmation, key P to O
    S->>O: secure message 0 (passed on)
    Note over O: Valid, so Pharmacy has the keys.<br/>The session is ready

    Note over O,P: One secure message
    Note over O: Make the header with the next sequence number.<br/>Sign label, header and message with Ed25519
    Note over O: Encrypt signature and message with AES-256-GCM.<br/>Key O to P, nonce = sequence number,<br/>header = associated data
    O->>S: header, ciphertext, tag
    Note over S: Can read the header.<br/>Cannot read the message
    S->>P: header, ciphertext, tag
    Note over P: 1. Check version, type, session, names, next number<br/>2. Check the GCM tag and decrypt<br/>3. Check the certificate and signature
    Note over P: Only now accept the message<br/>and expect the next number
```

If any check fails during the handshake, that side stops and makes no keys. If a check
fails on a secure message, the message is rejected and the expected number stays the same.

## Handshake messages

Sizes are in bytes, before base64 and JSON.

| Field | `hello` | `reply` | `finish` |
|---|---|---|---|
| Sent by | Outpatient Department | Pharmacy | Outpatient Department |
| Certificate (DER) | about 280 | about 267 | - |
| X25519 public key | 32 | 32 | - |
| Random nonce | 32 | 32 | - |
| Ed25519 signature | - | 64 | 64 |

Certificate sizes depend on the department's name, and can vary by a byte because of the
random serial number.

**Transcript:** these parts in this order, each with its length (4 bytes) in front:

1. `RH key exchange v1`
2. `initiator`, Outpatient Department, its certificate, public key and nonce
3. `responder`, Pharmacy, its certificate, public key and nonce

**What each side signs:** `RH handshake signature`, its own role (`initiator` or
`responder`), then the transcript. Each part has its length in front.

**Making the keys:** HKDF-SHA256 runs three times on the X25519 shared secret. The salt is
the SHA-256 hash of the transcript. The info is `RH key exchange v1` and one of these:

| Info | Result | Bytes |
|---|---|---|
| `initiator to responder key` | AES-256 key, Outpatient Department to Pharmacy | 32 |
| `responder to initiator key` | AES-256 key, Pharmacy to Outpatient Department | 32 |
| `session id` | Session ID, not secret | 16 |

## Message format

A message of *n* bytes from Outpatient Department to Pharmacy:

```text
 HEADER: readable, but cannot be changed (57 bytes)
+---------+------+------------+---------------+---------------+-----------------+
| Version | Type | Session ID | Sender        | Receiver      | Sequence number |
|    1    |  1   |     16     | 1 + 21 = 22   | 1 + 8 = 9     |        8        |
+---------+------+------------+---------------+---------------+-----------------+

 BODY: encrypted with AES-256-GCM (64 + n bytes)                TAG (16 bytes)
+----------------------------------+--------------------------+ +---------------+
| Ed25519 signature                | Message                  | | GCM tag       |
|                64                |            n             | |      16       |
+----------------------------------+--------------------------+ +---------------+
```

- **Total:** 57 + 64 + n + 16 = **n + 137 bytes**. For other departments it is
  n + 108 + the length of both names.
- **Sender and receiver:** one length byte, then the name. "Outpatient Department" is 21
  bytes and "Pharmacy" is 8.
- **Nonce:** 12 bytes, made from the sequence number. It is not sent.
- **Signature:** covers `RH message signature`, the header and the message, each with its
  length in front.
- **On the network:** the whole message is base64 inside JSON, with a 4-byte length in front.

| Type | Meaning | Message contents |
|---|---|---|
| 1 | Handshake confirmation | Empty |
| 2 | Text | UTF-8 text, up to 1 MB |
| 3 | File details | JSON: file ID, name, size, number of chunks, SHA-256 |
| 4 | File chunk | File ID (16), chunk number (8), up to 1 MB of the file |
| 5 | File received | File ID (16), SHA-256 (32) |

## Design choices

For the group to complete. "Choice" is what the code does. Measurements that may help are
in [results/summary.md](results/summary.md).

| Decision | Choice | Reason | Source |
|---|---|---|---|
| Architecture | Messages go through RH Application Server, encrypted from one department to the other | | |
| Trust | One RH Certificate Authority signs a certificate for each department | | |
| Certificate format and lifetime | X.509. Departments 1 year, CA 5 years | | |
| Certificate checks | Signed by the RH CA, in date, expected name, not a CA, Ed25519 key | | |
| Key agreement | X25519 with a new key pair for every session | | |
| Handshake authentication | Ed25519 signature over the whole transcript and the signer's role | | |
| Handshake freshness | A new random 32-byte nonce and X25519 key from each side | | |
| Key derivation | HKDF-SHA256, with the transcript hash as salt | | |
| Session keys | A separate 256-bit key for each direction | | |
| Handshake confirmation | Pharmacy's first encrypted message | | |
| Encryption | AES-256-GCM | | |
| GCM nonce | 96 bits, from the sequence number | | |
| GCM associated data | The whole header | | |
| Message signature | Ed25519 over the header and message, placed inside the encrypted part | | |
| Separate signature labels | `RH handshake signature` and `RH message signature` | | |
| Replay protection | Session ID, and only the next sequence number is accepted | | |
| Evidence of who sent a message | The receiver can keep the signed message and the sender's certificate | | |
| File integrity | SHA-256 of the whole file, sent in a signed message | | |
| Large files | Numbered 1 MB chunks, at most 100 MB | | |
| File names | Unsafe names are rejected, and existing files are never overwritten | | |
| Language and library | Python with the `cryptography` library | | |
