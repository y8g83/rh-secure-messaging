# Attack evidence

Made by `attack_demo.py` on 2026-12-27T01:04:48+00:00 (UTC). Every row comes from a real run on one computer,
with made-up data. The attacker controlled RH Application Server.

| Attack | Version | What the attacker did | Result | What happened |
|---|---|---|---|---|
| Eavesdropping | Insecure baseline | Read every message passing through the server | **Worked** | Pharmacy received "Test patient 001: 500 mg amoxicillin" |
| Eavesdropping | Our protocol | Read every message passing through the server | Stopped | Pharmacy received "Test patient 001: 500 mg amoxicillin". The attacker saw only ciphertext |
| Man-in-the-middle: change a message | Insecure baseline | Changed "500 mg" to "5000 mg" | **Worked** | Pharmacy received "Test patient 001: 5000 mg amoxicillin" and could not tell |
| Man-in-the-middle: change a message | Our protocol | Changed one bit of the ciphertext | Stopped | Pharmacy rejected it: bad tag: the message was changed or forged |
| Man-in-the-middle: swap a key | Insecure baseline | Nothing to do: there are no keys | Not needed | Messages are already readable and changeable without any keys |
| Man-in-the-middle: swap a key | Our protocol | Put its own X25519 public key into Outpatient Department's hello | Stopped | Outpatient Department stopped: bad signature: the handshake was changed, replayed or forged |
| Man-in-the-middle: fake certificate | Insecure baseline | Nothing to do: there are no certificates | Not needed | Anyone can claim to be Pharmacy, see 'Pretending to be a department' |
| Man-in-the-middle: fake certificate | Our protocol | Answered as Pharmacy with a certificate from its own fake CA | Stopped | Outpatient Department stopped: certificate rejected: untrusted: not signed by the RH CA |
| Pretending to be a department | Insecure baseline | Sent a message to Outpatient Department, claiming to be "Pharmacy" | **Worked** | Outpatient Department accepted it as from Pharmacy |
| Pretending to be a department | Our protocol | Answered as Pharmacy with Pharmacy's real certificate, but without its private key | Stopped | Outpatient Department stopped: bad signature: the handshake was changed, replayed or forged |
| Replay | Insecure baseline | Sent the same message to Pharmacy twice | **Worked** | Pharmacy accepted both copies, so the dose could be given twice |
| Replay | Our protocol | Sent the same protected message to Pharmacy twice | Stopped | Pharmacy accepted the first ("Test patient 001: 500 mg amoxicillin") and rejected the copy: wrong sequence number: replayed, missing or out of order |
| Replay | Our protocol | Sent the old message again, in a new session | Stopped | Pharmacy rejected it: wrong session |

What the attacker saw in each case is in `attack_log.jsonl`.
