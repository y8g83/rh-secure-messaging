# Benchmark results

Made by `benchmark.py` from `timings_raw.csv` and `memory_raw.csv`. Do not edit the numbers
by hand: run it again instead.

## This computer

| Detail | Value |
|---|---|
| measured at utc | 2026-12-18T20:09:07+00:00 |
| mode | full |
| timed runs | 30 |
| warmup calls | 3 |
| memory runs | 3 |
| operating system | Windows-11-10.0.22631-SP0 |
| processor | 11th Gen Intel(R) Core(TM) i9-11900H @ 2.50GHz |
| logical processors | 16 |
| memory gb | 32.0 |
| python | CPython 3.12.5 |
| cryptography | 51.0.1 |
| openssl | OpenSSL 4.1.1 1 Dec 2026 |
| code version | 9ee9a24 plus uncommitted code changes |

## How to read the results

- Each measurement was warmed up, then timed 30 times with `time.perf_counter`.
- Very fast operations were repeated within one run ("calls"), and the time was divided by the calls.
- No run was removed. The comparisons use the median, because one slow run changes it less than the mean.
- Everything ran on one computer, so there is no real network delay. 1 KB = 1,024 bytes.
- The baseline has no handshake and no file transfer. Its file figures use a plain sender written for
  this benchmark: the same chunks and server, with no hash, encryption, signature or checks.
- The server's printing of whole baseline messages was switched off, because it would slow only the baseline.
- Messages are at most 1 MB, so larger sizes are measured for single algorithms and for files.
- File times do not include the handshake, which is listed separately.

## Security cost: insecure baseline and our protocol (median time)

| Operation | Size | Insecure baseline | Our protocol | Our protocol ÷ Insecure baseline |
|---|---|---|---|---|
| Send message through the server | 1 KB | 84.9 µs | 442 µs | 5.21 |
| Send message through the server | 10 KB | 124 µs | 574 µs | 4.62 |
| Send message through the server | 100 KB | 675 µs | 2.31 ms | 3.41 |
| Send message through the server | 1 MB | 8.34 ms | 25.7 ms | 3.08 |
| Send file through the server | 1 KB | 1.53 ms | 3.57 ms | 2.33 |
| Send file through the server | 10 KB | 1.25 ms | 3.72 ms | 2.99 |
| Send file through the server | 100 KB | 2.47 ms | 5.31 ms | 2.15 |
| Send file through the server | 1 MB | 19.4 ms | 31.8 ms | 1.64 |
| Send file through the server | 5 MB | 95.9 ms | 133 ms | 1.38 |
| Send file through the server | 20 MB | 361 ms | 494 ms | 1.37 |

## Algorithm choice: Ed25519 and RSA-3072 (median time)

RSA uses PSS padding for signatures and OAEP for encrypting a key, both with SHA-256.

| Operation | Size | Ed25519 | RSA-3072 | RSA-3072 ÷ Ed25519 |
|---|---|---|---|---|
| Generate key pair | - | 34.5 µs | 149 ms | 4,305 |
| Sign | 1 KB | 38.2 µs | 753 µs | 19.7 |
| Verify | 1 KB | 98.8 µs | 42.2 µs | 0.427 |
| Sign | 10 KB | 62.1 µs | 871 µs | 14 |
| Verify | 10 KB | 108 µs | 45.7 µs | 0.423 |
| Sign | 100 KB | 287 µs | 774 µs | 2.7 |
| Verify | 100 KB | 221 µs | 96.8 µs | 0.438 |
| Sign | 1 MB | 2.66 ms | 1.35 ms | 0.508 |
| Verify | 1 MB | 1.43 ms | 646 µs | 0.452 |
| Sign | 5 MB | 13.6 ms | 3.79 ms | 0.279 |
| Verify | 5 MB | 6.77 ms | 3.04 ms | 0.449 |
| Sign | 20 MB | 54.3 ms | 13.5 ms | 0.249 |
| Verify | 20 MB | 27.4 ms | 13 ms | 0.475 |

X25519 generates a key pair in 33.9 µs.

| Sharing a secret | Median time |
|---|---|
| X25519 exchange (each side) | 29.6 µs |
| RSA-3072 encrypt key (sender) | 39.3 µs |
| RSA-3072 decrypt key (receiver) | 751 µs |

These are not equal in security. X25519 with a new key each time protects old sessions if a
long-term key is stolen. Encrypting a key with a long-term RSA key does not.

| Size in bytes | Ed25519 | X25519 | RSA-3072 |
|---|---|---|---|
| Public key (DER format) | 44 | 44 | 422 |
| Signature | 64 | - | 384 |
| Encrypted 32-byte key | - | - | 384 |

## Peak memory

Memory was measured with Python's `tracemalloc`, in a separate pass after all timing
had finished, because it slows the code down. The figure is the highest extra memory
during one call, on top of what was already in use.

**What `tracemalloc` cannot see:**

- memory used inside the `cryptography` library and OpenSSL (written in Rust and C),
  except for results they hand back to Python
- the operating system's network buffers and file cache
- the memory of Python itself, loaded libraries and thread stacks

So the real memory use of the program is higher. Use these figures to compare versions
and sizes, not as the total. For messages and files through the server, the figure covers
the sender, the server and the receiver together, because all three run in one program.

| Operation | Size | Insecure baseline | Our protocol | Our protocol ÷ Insecure baseline |
|---|---|---|---|---|
| Send message through the server | 1 KB | 7.13 KB | 11.9 KB | 1.67 |
| Send message through the server | 10 KB | 43.1 KB | 110 KB | 2.56 |
| Send message through the server | 100 KB | 403 KB | 771 KB | 1.91 |
| Send message through the server | 1 MB | 4 MB | 7.67 MB | 1.92 |
| Send file through the server | 1 KB | 1.01 MB | 1.01 MB | 0.999 |
| Send file through the server | 10 KB | 1.01 MB | 1.02 MB | 1.01 |
| Send file through the server | 100 KB | 1.01 MB | 1.11 MB | 1.09 |
| Send file through the server | 1 MB | 6.68 MB | 8.69 MB | 1.3 |
| Send file through the server | 5 MB | 12 MB | 18 MB | 1.5 |
| Send file through the server | 20 MB | 10.7 MB | 18 MB | 1.69 |

This is the highest of 3 run(s). Other operations are in `memory_raw.csv`.

## All timings

| Operation | Variant | Size | Mean | Median | Standard deviation | Runs | Calls |
|---|---|---|---|---|---|---|---|
| Generate key pair | Ed25519 | - | 37.8 µs | 34.5 µs | 9.66 µs | 30 | 62 |
| Generate key pair | X25519 | - | 36.6 µs | 33.9 µs | 7.46 µs | 30 | 59 |
| Generate key pair | RSA-3072 | - | 171 ms | 149 ms | 116 ms | 30 | 1 |
| Share a secret | X25519 exchange (each side) | - | 29.7 µs | 29.6 µs | 0.636 µs | 30 | 68 |
| Share a secret | RSA-3072 encrypt key (sender) | - | 39.3 µs | 39.3 µs | 1.96 µs | 30 | 50 |
| Share a secret | RSA-3072 decrypt key (receiver) | - | 773 µs | 751 µs | 70 µs | 30 | 3 |
| Sign | Ed25519 | 1 KB | 38.3 µs | 38.2 µs | 0.947 µs | 30 | 49 |
| Sign | RSA-3072 | 1 KB | 778 µs | 753 µs | 81.4 µs | 30 | 3 |
| Verify | Ed25519 | 1 KB | 99.3 µs | 98.8 µs | 1.99 µs | 30 | 19 |
| Verify | RSA-3072 | 1 KB | 42.2 µs | 42.2 µs | 1.21 µs | 30 | 47 |
| Encrypt | AES-256-GCM | 1 KB | 1.16 µs | 1.13 µs | 0.17 µs | 30 | 1000 |
| Decrypt | AES-256-GCM | 1 KB | 1.26 µs | 1.26 µs | 0.082 µs | 30 | 1000 |
| Sign | Ed25519 | 10 KB | 64 µs | 62.1 µs | 5.67 µs | 30 | 32 |
| Sign | RSA-3072 | 10 KB | 887 µs | 871 µs | 156 µs | 30 | 3 |
| Verify | Ed25519 | 10 KB | 114 µs | 108 µs | 19.8 µs | 30 | 10 |
| Verify | RSA-3072 | 10 KB | 45.9 µs | 45.7 µs | 0.783 µs | 30 | 44 |
| Encrypt | AES-256-GCM | 10 KB | 5.2 µs | 5.12 µs | 0.29 µs | 30 | 909 |
| Decrypt | AES-256-GCM | 10 KB | 4.84 µs | 4.7 µs | 0.44 µs | 30 | 455 |
| Sign | Ed25519 | 100 KB | 286 µs | 287 µs | 11.7 µs | 30 | 8 |
| Sign | RSA-3072 | 100 KB | 798 µs | 774 µs | 70.7 µs | 30 | 3 |
| Verify | Ed25519 | 100 KB | 225 µs | 221 µs | 11.6 µs | 30 | 9 |
| Verify | RSA-3072 | 100 KB | 97.4 µs | 96.8 µs | 3.62 µs | 30 | 14 |
| Encrypt | AES-256-GCM | 100 KB | 45.4 µs | 46 µs | 2.41 µs | 30 | 191 |
| Decrypt | AES-256-GCM | 100 KB | 46.2 µs | 45.5 µs | 2.18 µs | 30 | 195 |
| Sign | Ed25519 | 1 MB | 2.67 ms | 2.66 ms | 49.9 µs | 30 | 1 |
| Sign | RSA-3072 | 1 MB | 1.38 ms | 1.35 ms | 109 µs | 30 | 2 |
| Verify | Ed25519 | 1 MB | 1.44 ms | 1.43 ms | 27.4 µs | 30 | 2 |
| Verify | RSA-3072 | 1 MB | 652 µs | 646 µs | 19.5 µs | 30 | 4 |
| Encrypt | AES-256-GCM | 1 MB | 241 µs | 236 µs | 14.1 µs | 30 | 9 |
| Decrypt | AES-256-GCM | 1 MB | 252 µs | 245 µs | 17.1 µs | 30 | 9 |
| Sign | Ed25519 | 5 MB | 13.6 ms | 13.6 ms | 331 µs | 30 | 1 |
| Sign | RSA-3072 | 5 MB | 3.85 ms | 3.79 ms | 173 µs | 30 | 1 |
| Verify | Ed25519 | 5 MB | 6.95 ms | 6.77 ms | 818 µs | 30 | 1 |
| Verify | RSA-3072 | 5 MB | 3.06 ms | 3.04 ms | 124 µs | 30 | 1 |
| Encrypt | AES-256-GCM | 5 MB | 1.55 ms | 1.42 ms | 384 µs | 30 | 2 |
| Decrypt | AES-256-GCM | 5 MB | 1.42 ms | 1.39 ms | 162 µs | 30 | 2 |
| Sign | Ed25519 | 20 MB | 55.3 ms | 54.3 ms | 2.26 ms | 30 | 1 |
| Sign | RSA-3072 | 20 MB | 13.7 ms | 13.5 ms | 807 µs | 30 | 1 |
| Verify | Ed25519 | 20 MB | 28 ms | 27.4 ms | 2.36 ms | 30 | 1 |
| Verify | RSA-3072 | 20 MB | 13.2 ms | 13 ms | 924 µs | 30 | 1 |
| Encrypt | AES-256-GCM | 20 MB | 6.27 ms | 6.02 ms | 993 µs | 30 | 1 |
| Decrypt | AES-256-GCM | 20 MB | 5.91 ms | 5.89 ms | 514 µs | 30 | 1 |
| Issue certificate | Our protocol | - | 77.3 µs | 76.5 µs | 2.58 µs | 30 | 25 |
| Verify certificate | Our protocol | - | 114 µs | 113 µs | 3.19 µs | 30 | 18 |
| Handshake, both sides, no network | Our protocol | - | 884 µs | 796 µs | 216 µs | 30 | 3 |
| Protect message (sign and encrypt) | Our protocol | 1 KB | 42.2 µs | 41.6 µs | 2.75 µs | 30 | 47 |
| Open message (decrypt and verify) | Our protocol | 1 KB | 237 µs | 236 µs | 7.63 µs | 30 | 9 |
| Protect message (sign and encrypt) | Our protocol | 10 KB | 67.8 µs | 68.1 µs | 3.39 µs | 30 | 29 |
| Open message (decrypt and verify) | Our protocol | 10 KB | 252 µs | 251 µs | 5.68 µs | 30 | 9 |
| Protect message (sign and encrypt) | Our protocol | 100 KB | 329 µs | 325 µs | 12.8 µs | 30 | 7 |
| Open message (decrypt and verify) | Our protocol | 100 KB | 415 µs | 413 µs | 19.8 µs | 30 | 6 |
| Protect message (sign and encrypt) | Our protocol | 1 MB | 4.21 ms | 4.25 ms | 306 µs | 30 | 1 |
| Open message (decrypt and verify) | Our protocol | 1 MB | 3.19 ms | 3.01 ms | 563 µs | 30 | 1 |
| Handshake through the server | Our protocol | - | 1.89 ms | 1.94 ms | 192 µs | 30 | 1 |
| Send message through the server | Insecure baseline | 1 KB | 90 µs | 84.9 µs | 15.4 µs | 30 | 1 |
| Send message through the server | Our protocol | 1 KB | 464 µs | 442 µs | 75.8 µs | 30 | 1 |
| Send message through the server | Insecure baseline | 10 KB | 143 µs | 124 µs | 34.1 µs | 30 | 1 |
| Send message through the server | Our protocol | 10 KB | 585 µs | 574 µs | 61 µs | 30 | 1 |
| Send message through the server | Insecure baseline | 100 KB | 668 µs | 675 µs | 61.7 µs | 30 | 1 |
| Send message through the server | Our protocol | 100 KB | 2.31 ms | 2.31 ms | 122 µs | 30 | 1 |
| Send message through the server | Insecure baseline | 1 MB | 8.31 ms | 8.34 ms | 430 µs | 30 | 1 |
| Send message through the server | Our protocol | 1 MB | 26 ms | 25.7 ms | 1.34 ms | 30 | 1 |
| Send file through the server | Insecure baseline | 1 KB | 1.6 ms | 1.53 ms | 449 µs | 30 | 1 |
| Send file through the server | Our protocol | 1 KB | 3.64 ms | 3.57 ms | 330 µs | 30 | 1 |
| Send file through the server | Insecure baseline | 10 KB | 1.3 ms | 1.25 ms | 168 µs | 30 | 1 |
| Send file through the server | Our protocol | 10 KB | 3.85 ms | 3.72 ms | 489 µs | 30 | 1 |
| Send file through the server | Insecure baseline | 100 KB | 2.51 ms | 2.47 ms | 246 µs | 30 | 1 |
| Send file through the server | Our protocol | 100 KB | 5.38 ms | 5.31 ms | 301 µs | 30 | 1 |
| Send file through the server | Insecure baseline | 1 MB | 19.3 ms | 19.4 ms | 792 µs | 30 | 1 |
| Send file through the server | Our protocol | 1 MB | 35.1 ms | 31.8 ms | 10.9 ms | 30 | 1 |
| Send file through the server | Insecure baseline | 5 MB | 99.3 ms | 95.9 ms | 10.9 ms | 30 | 1 |
| Send file through the server | Our protocol | 5 MB | 133 ms | 133 ms | 4.27 ms | 30 | 1 |
| Send file through the server | Insecure baseline | 20 MB | 360 ms | 361 ms | 8.27 ms | 30 | 1 |
| Send file through the server | Our protocol | 20 MB | 499 ms | 494 ms | 16.1 ms | 30 | 1 |
