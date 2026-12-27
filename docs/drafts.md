# Drafts for the report

**These are first drafts for the group to check and rewrite in your own words.** The
facts about our system come from the code, `results/summary.md` and
`results/attacks/evidence.md`. Before citing any source, open it yourselves and check
it says what we claim. Text in [square brackets] is something only the group can add.

Each section is shorter than its word budget, so there is room to add your own analysis.

## Introduction and assumptions

The Royal Hospital (RH) needs its departments to exchange messages and files, including
patient records, through RH Application Server. We designed and built a protocol that
protects these messages, even if RH Application Server or the network is controlled by
an attacker.

Assumptions:

- Departments' computers and private keys are not compromised (Step 5 discusses what
  happens if they are).
- The RH Certificate Authority is trusted and its private key is kept safe.
- RH Application Server only passes messages on. We do not trust it to keep them secret
  or unchanged.
- Department clocks are roughly correct, because certificates have start and end dates.
- Availability (for example DDoS) is mostly outside what a messaging protocol can fix.
  [Agree this choice as a group: task 2.2.]
- All testing used made-up patient data on our own computers.

## Step 1: Security challenges

[Add the ten challenges exactly as listed in the brief. Our task plan names DDoS,
ransomware, injection, rogue devices and social engineering among them.]

| Challenge | In scope for messaging? | Confidentiality | Integrity | Authentication | Non-repudiation |
|---|---|---|---|---|---|
| Eavesdropping on the network | Yes | Breaks | | | |
| Changing messages in transit | Yes | | Breaks | | |
| Pretending to be a department | Yes | Breaks | Breaks | Breaks | Breaks |
| Replaying old messages | Yes | | Breaks | | |
| DDoS | Partly: the protocol cannot stop it | | | | |
| Ransomware | No: an endpoint problem | Breaks | Breaks | | |
| [the rest of the brief's list] | | | | | |

Availability is not in the brief's list of goals. [State our choice from the
assumptions here.]

## Step 2: Attacker model and assets

**Attacker model.** We use the Dolev-Yao model (Dolev and Yao, 1983). The attacker
controls the network and RH Application Server, so it can read, intercept, change, drop,
replay and insert any message. It cannot break the cryptography without the keys, and it
cannot read a department's private key. `attack_demo.py` puts the attacker exactly
there: inside RH Application Server.

**Assets.**

| Asset | Why it matters |
|---|---|
| Patient health records in messages and files | Confidential and must not be changed |
| Department private keys | Whoever has one can act as that department |
| RH CA private key | Whoever has it can create any department's certificate |
| Session keys | Read and change every message in one session |

[Classify every entity in Figure 1 by zone (intranet, extranet, outside), data and role,
using the exact names. Add the annotated Figure 1.]

## Step 3: Design reasons

These suggest the "Reason" and "Source" columns for [PROTOCOL.md](../PROTOCOL.md).

| Choice | Suggested reason | Source to check |
|---|---|---|
| End-to-end encryption between departments | RH Application Server cannot read or change messages, even if compromised | Dolev and Yao (1983) |
| RH Certificate Authority | Public keys must be authenticated, or a man-in-the-middle can swap them. A CA lets each department check the others with one trusted certificate | Cooper et al. (2008) |
| Ed25519 signatures | Fast, 64-byte signatures and small keys. Our measurements: signing 1 KB took 0.038 ms against 0.75 ms for RSA-3072 | Josefsson and Liusvaara (2017); Bernstein et al. (2012) |
| X25519 with a new key each session | Forward secrecy: stealing a long-term key later does not reveal old sessions. Making a key pair took 0.034 ms against 149 ms for RSA-3072 | Langley, Hamburg and Turner (2016) |
| Signing the whole transcript and the signer's role | Ties both identities, both keys and both nonces together, so nothing can be swapped or reflected. TLS 1.3 uses the same idea | Rescorla (2018) |
| HKDF-SHA256 | Turns the shared secret into separate keys for each purpose | Krawczyk and Eronen (2010) |
| AES-256-GCM | Confidentiality and integrity together. Unlike ECB, it hides patterns. Unlike CBC alone, it detects changes | Dworkin (2007); Paar and Pelzl (2010) |
| Nonce from the sequence number | GCM is broken if a nonce repeats with the same key. A counter never repeats, and separate keys for each direction mean two senders never share a key | Dworkin (2007) |
| Signature inside the encrypted part | Gives non-repudiation, which GCM's shared key cannot. Hiding it means the server cannot link it to the sender | Paar and Pelzl (2010) |
| Session ID and sequence number | Rejects replayed, reordered, missing and old-session messages | [find a source] |
| 1 MB chunks and SHA-256 | Large files without loading them into memory. The hash shows the whole file arrived unchanged | [find a source] |

**Key sizes.** AES-256 gives 256-bit security. X25519 and Ed25519 give about 128-bit
security, which NIST rates the same as 3072-bit RSA (Barker, 2020). [Check this table in
SP 800-57 and cite it.]

**Test results.** 90 automatic tests pass. They check that messages and files arrive
unchanged, and that changed, replayed, reordered and wrongly signed messages, untrusted
certificates and unsafe file names are all rejected. We also removed protections one at
a time to prove the tests catch each one.

**What the measurements show.** Measured on one laptop, 30 runs each, medians:

- **Cost of security:** a 1 KB message took 0.44 ms instead of 0.085 ms, and a 20 MB file
  494 ms instead of 361 ms. The extra time matters less as size grows, because sending
  the data then dominates.
- **Symmetric against asymmetric:** encrypting 1 KB with AES-256-GCM took 1.1 µs, about 34
  times faster than signing it with Ed25519. This is why we sign once per message and
  encrypt with AES, rather than using public-key encryption for the data.
- **Ed25519 against RSA-3072:** Ed25519 is much faster at making keys and at signing small
  messages. RSA-3072 is about twice as fast at verifying, and faster at signing 1 MB or
  more. Our handshake makes new keys every session and most messages are small, so
  Ed25519 suits us. [Discuss whether this changes for large files.]
- **Memory:** about 18 MB of Python memory at most for both 5 MB and 20 MB files, because
  files are read and written one chunk at a time. This leaves out memory inside OpenSSL.

## Step 4: Attack simulations

The attacker controls RH Application Server (`attack_demo.py`), which is the Dolev-Yao
position from Step 2. Each attack was run on the insecure baseline and on our protocol,
on one computer with made-up data. Results are in `results/attacks/evidence.md`.

| Attack | Baseline | Our protocol |
|---|---|---|
| Eavesdropping | The server read the patient message | The server saw only ciphertext |
| Changing a message | "500 mg" became "5000 mg" and Pharmacy accepted it | Pharmacy rejected it: the GCM tag did not match |
| Swapping a key | No keys to swap | Outpatient Department stopped: the handshake signature did not match |
| Fake certificate | No certificates | Outpatient Department stopped: not signed by the RH CA |
| Pretending to be Pharmacy | Accepted | Stopped: the attacker had Pharmacy's public certificate but not its private key |
| Replay | Accepted twice | Rejected: wrong sequence number, and in a new session, wrong session |

The tests also showed defence in depth: with the handshake signature check removed, the
fake Pharmacy was still stopped by the signature on each message.

[Add screenshots and a Wireshark capture, before and after, and explain them.]

## Step 5: Security analysis

**Against each Dolev-Yao capability:**

| Capability | How we stop it |
|---|---|
| Read | AES-256-GCM with keys only the two departments know |
| Change | GCM tag, plus an Ed25519 signature on every message |
| Replay or reorder | Session ID and the next expected sequence number |
| Insert or impersonate | Certificates from the RH CA and signatures with private keys |
| Swap keys in the handshake | Both sides sign the whole transcript |
| Drop or delay | **Not stopped.** It is detected only as a missing sequence number or a timeout |

**Weaknesses, from the code** (see the "Limits" lists in the README):

- The server can still block messages, see who talks to whom, and see message sizes.
- If a message is lost, the session must restart. The last messages can be dropped
  without anyone noticing.
- A stolen department key works until its certificate expires, because there is no
  revocation. Private key files have no password.
- A stolen CA key would let the attacker create any department's certificate.
- Evidence does not prove when a message was sent, only who signed it.
- X25519 and Ed25519 would not resist a large quantum computer.

**Threats the protocol cannot fix** [link each to a Step 1 challenge]: DDoS needs rate
limiting and network controls. Ransomware needs patching, backups and network
segmentation. Injection needs input validation and an application firewall. Rogue
devices need 802.1X. Social engineering needs MFA and training.

**Improvements:** certificate revocation, key rotation, keeping private keys in a
hardware security module, resuming large transfers, hybrid post-quantum key exchange,
and a formal check of the handshake with a tool such as ProVerif or Tamarin.

## References

Check each one before citing it. Some are on the module reading list.

- Barker, E. (2020) *Recommendation for Key Management: Part 1 – General*. NIST Special
  Publication 800-57 Part 1 Revision 5. Gaithersburg, MD: National Institute of Standards
  and Technology.
- Bernstein, D.J., Duif, N., Lange, T., Schwabe, P. and Yang, B.-Y. (2012) 'High-speed
  high-security signatures', *Journal of Cryptographic Engineering*, 2(2), pp. 77–89.
- Cooper, D. et al. (2008) *Internet X.509 Public Key Infrastructure Certificate and
  Certificate Revocation List (CRL) Profile*. RFC 5280. IETF.
- Dolev, D. and Yao, A. (1983) 'On the security of public key protocols', *IEEE
  Transactions on Information Theory*, 29(2), pp. 198–208.
- Dworkin, M. (2007) *Recommendation for Block Cipher Modes of Operation:
  Galois/Counter Mode (GCM) and GMAC*. NIST Special Publication 800-38D.
- Josefsson, S. and Liusvaara, I. (2017) *Edwards-Curve Digital Signature Algorithm
  (EdDSA)*. RFC 8032. IETF.
- Krawczyk, H. and Eronen, P. (2010) *HMAC-based Extract-and-Expand Key Derivation
  Function (HKDF)*. RFC 5869. IETF.
- Langley, A., Hamburg, M. and Turner, S. (2016) *Elliptic Curves for Security*. RFC 7748.
  IETF.
- Paar, C. and Pelzl, J. (2010) *Understanding Cryptography*. Berlin: Springer.
- Rescorla, E. (2018) *The Transport Layer Security (TLS) Protocol Version 1.3*. RFC 8446.
  IETF.
