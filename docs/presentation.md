# Presentation plan and questions

30 minutes, then 15 minutes of questions, which can go to anyone. About 25 minutes on
the messaging system, including the attack demo, and about 5 on the fun activity.
Rehearse to time at least twice, once using the recorded backup.

## Slides

| # | Slide | Minutes | Content | Who |
|---|---|---|---|---|
| 1 | Title | 0.5 | Group, module, the problem in one line | |
| 2 | The problem | 2 | RH departments share patient records through RH Application Server. What could go wrong | |
| 3 | Security challenges | 2 | The in-scope challenges and the goals each breaks (Step 1) | |
| 4 | The attacker | 2 | Dolev-Yao: the attacker owns the server and the network. Assets and assumptions (Step 2) | |
| 5 | Our design | 3 | The sequence diagram from PROTOCOL.md. One sentence per step | |
| 6 | Why these choices | 3 | Ed25519, X25519, AES-256-GCM, HKDF, sequence numbers, each with its reason | |
| 7 | Message format | 1.5 | The format diagram: 137 bytes of overhead | |
| 8 | Large files | 1.5 | 1 MB chunks, SHA-256, temporary file, unsafe names rejected | |
| 9 | Live attack demo | 5 | `python attack_demo.py --pause --show-server` | |
| 10 | Results | 2.5 | `files.png` and `keys.png`. The cost of security and Ed25519 against RSA, both sides | |
| 11 | What we cannot stop | 1.5 | Blocking, metadata, stolen keys, quantum computers. Other controls RH needs (Step 5) | |
| 12 | Fun activity | 5 | Demonstrate it | |
| 13 | Summary | 0.5 | Three things to remember | |

For the demo: run it once just before presenting, keep the recording open in another
window, and make the terminal text large.

## Likely questions, with short answers

**Why not just use TLS?**
TLS protects each link, so RH Application Server would see every message. We need
end-to-end protection between departments, and signatures that prove who wrote a message
later. Our handshake uses the same ideas as TLS 1.3: signed ephemeral key exchange and
HKDF.

**Why Ed25519 and not RSA?**
It makes keys in 0.034 ms against 149 ms, signs small messages about 20 times faster,
and has 64-byte signatures against 384. Be honest: RSA-3072 verifies about twice as fast.

**Why a new X25519 key every session?**
Forward secrecy. If a department's long-term key is stolen later, old sessions stay
secret, because their X25519 keys were deleted.

**Why both a GCM tag and a signature?**
Both departments share the GCM key, so the tag cannot prove which of them wrote a
message. The signature can, which gives non-repudiation.

**What if a private key is stolen?**
The thief can act as that department until its certificate expires, because we have no
revocation. Old sessions stay secret. Improvements: revocation, shorter certificates,
hardware security modules.

**What if the CA key is stolen?**
The attacker could create a certificate for any department. Keep the CA key offline, or
in a hardware security module.

**How do you stop replay?**
Every message has the session ID and a sequence number. The receiver accepts only the
next number, and only after the tag and signature check out. The demo shows both cases.

**Why is the GCM nonce the sequence number?**
A repeated nonce with the same key breaks GCM. A counter never repeats, each direction
has its own key, and a session can only be used once.

**What can the server still see?**
Who talks to whom, when, and how big each message is. It can also block messages.

**Why these key sizes?**
AES-256 gives 256-bit security, and X25519 and Ed25519 about 128-bit, which NIST rates
the same as 3072-bit RSA (SP 800-57).

**Would this survive quantum computers?**
No. X25519 and Ed25519 would be broken. A hybrid post-quantum key exchange would be the
next step. AES-256 stays strong.

**What happens to a file if the connection breaks?**
The temporary file is deleted, both sides report an error, and the sender starts again
with a new session. A partial file never gets its real name.

**How do you know your tests work?**
We removed each protection in a copy and checked that the tests failed.

**What would you improve with more time?**
Certificate revocation, resuming large files, a formal check of the handshake, and
testing across separate computers.
