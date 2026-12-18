"""Measure the time and memory used by our protocol.

    python benchmark.py            # full run, saved in results/
    python benchmark.py --quick    # a short check, saved in results/quick/

Close other programs first, because they change the timings. Every number comes
from this computer. Nothing is removed, adjusted or estimated.
"""
import argparse
import base64
import contextlib
import csv
import gc
import itertools
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any, Callable, NamedTuple

import cryptography
from cryptography.hazmat.backends.openssl import backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from certificates import create_ca, issue_certificate, verify_certificate
from department import connect_receiver
from file_transfer import CHUNK_SIZE, count_chunks, receive_file, send_file
from framing import recv_frame, send_frame
from handshake import Identity, Initiator, Responder
from relay_server import RelayServer
from secure_channel import SecureChannel, accept_channel, open_channel, receive_message, send_message

KB, MB = 1024, 1024 * 1024
A, B = "Outpatient Department", "Pharmacy"
RESULTS = Path(__file__).parent / "results"


class Settings(NamedTuple):
    name: str
    sizes: tuple
    runs: int  # timed runs of each measurement
    warmups: int  # calls before timing starts, not recorded
    memory_runs: int


FULL = Settings("full", (KB, 10 * KB, 100 * KB, MB, 5 * MB, 20 * MB), runs=30, warmups=3, memory_runs=3)
QUICK = Settings("quick", (KB, 100 * KB), runs=3, warmups=1, memory_runs=1)
SHORTEST_RUN = 0.002  # seconds; very fast operations are repeated within a run to last this long


class Measurement(NamedTuple):
    operation: str
    variant: str
    size: Any  # bytes, or "" when size does not apply
    call: Callable  # the only part that is timed
    prepare: Callable = lambda: None  # makes the input for one call, not timed
    clean_up: Callable = lambda prepared, result: None  # not timed
    repeat: bool = True  # may one run contain several calls?


# ---------- What we measure ----------

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def algorithm_measurements(sizes):
    """Single algorithms, without our protocol or the network."""
    ed, x, rsa_private = Ed25519PrivateKey.generate(), X25519PrivateKey.generate(), rsa_key()
    ed_public, rsa_public = ed.public_key(), rsa_private.public_key()
    peer = X25519PrivateKey.generate().public_key()
    yield Measurement("Generate key pair", "Ed25519", "", lambda _: Ed25519PrivateKey.generate())
    yield Measurement("Generate key pair", "X25519", "", lambda _: X25519PrivateKey.generate())
    yield Measurement("Generate key pair", "RSA-3072", "", lambda _: rsa_key())

    # Two ways to share a secret. RSA sends one side's random key to the other.
    secret = os.urandom(32)
    wrapped = rsa_public.encrypt(secret, OAEP)
    yield Measurement("Share a secret", "X25519 exchange (each side)", "", lambda _: x.exchange(peer))
    yield Measurement("Share a secret", "RSA-3072 encrypt key (sender)", "", lambda _: rsa_public.encrypt(secret, OAEP))
    yield Measurement("Share a secret", "RSA-3072 decrypt key (receiver)", "",
                      lambda _: rsa_private.decrypt(wrapped, OAEP))

    aes = AESGCM(AESGCM.generate_key(bit_length=256))
    numbers = itertools.count()
    for size in sizes:
        data = os.urandom(size)
        ed_signature = ed.sign(data)
        rsa_signature = rsa_private.sign(data, PSS, hashes.SHA256())
        nonce = next(numbers).to_bytes(12, "big")
        sealed = aes.encrypt(nonce, data, None)
        # "d=data" fixes the value now, so it cannot change when the loop moves on
        yield Measurement("Sign", "Ed25519", size, lambda _, d=data: ed.sign(d))
        yield Measurement("Sign", "RSA-3072", size, lambda _, d=data: rsa_private.sign(d, PSS, hashes.SHA256()))
        yield Measurement("Verify", "Ed25519", size, lambda _, d=data, s=ed_signature: ed_public.verify(s, d))
        yield Measurement("Verify", "RSA-3072", size,
                          lambda _, d=data, s=rsa_signature: rsa_public.verify(s, d, PSS, hashes.SHA256()))
        yield Measurement("Encrypt", "AES-256-GCM", size, lambda n, d=data: aes.encrypt(n, d, None),
                          prepare=lambda: next(numbers).to_bytes(12, "big"))
        yield Measurement("Decrypt", "AES-256-GCM", size, lambda _, n=nonce, s=sealed: aes.decrypt(n, s, None))


def protocol_measurements(sizes, a, b, ca_key):
    """Our own code, without the network."""
    yield Measurement("Issue certificate", "Our protocol", "",
                      lambda _: issue_certificate(A, a.private_key.public_key(), ca_key))
    yield Measurement("Verify certificate", "Our protocol", "", lambda _: verify_certificate(a.cert, A, a.ca_cert))
    yield Measurement("Handshake, both sides, no network", "Our protocol", "", lambda _: handshake(a, b))

    only_sends = SecureChannel(a, handshake(a, b)[0])
    a_session, b_session = handshake(a, b)
    sender, receiver = SecureChannel(a, a_session), SecureChannel(b, b_session)
    for size in sizes:
        if size <= MB:  # our largest message; bigger things are sent as files
            data = os.urandom(size)
            yield Measurement("Protect message (sign and encrypt)", "Our protocol", size,
                              lambda _, d=data: only_sends.encrypt(d))
            yield Measurement("Open message (decrypt and verify)", "Our protocol", size, receiver.decrypt,
                              prepare=lambda d=data: sender.encrypt(d))


def handshake(a, b):
    """The whole key exchange in memory. Return both sessions."""
    initiator, responder = Initiator(a, B), Responder(b, A)
    finish, a_session = initiator.finish(responder.reply(initiator.hello()))
    return a_session, responder.finish(finish)


class QuietRelay(RelayServer):
    """The baseline server prints each whole message. That would slow only the baseline."""

    def forward(self, sender, message):
        self.send_status(sender, self.deliver(message))


def network_measurements(sizes, a, b):
    """Through RH Application Server, all on this computer."""
    with contextlib.ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(contextlib.redirect_stdout(stack.enter_context(open(os.devnull, "w"))))
        server = QuietRelay(port=0)
        stack.callback(server.close)
        threading.Thread(target=server.run, daemon=True).start()
        a_sock = stack.enter_context(connect_receiver(A, port=server.port))
        b_sock = stack.enter_context(connect_receiver(B, port=server.port))
        for sock in (a_sock, b_sock):
            sock.settimeout(60)
        pharmacy = stack.enter_context(ThreadPoolExecutor(1))  # runs the receiving side

        def start_session(_=None):
            answer = pharmacy.submit(accept_channel, b_sock, b, A)
            return open_channel(a_sock, a, B), answer.result()

        yield Measurement("Handshake through the server", "Our protocol", "", start_session, repeat=False)
        channels = start_session()
        yield from message_measurements(sizes, a_sock, b_sock, *channels)
        yield from file_measurements(sizes, a_sock, b_sock, *channels, folder, pharmacy)


def message_measurements(sizes, a_sock, b_sock, a_channel, b_channel):
    def insecure(text):
        send_frame(a_sock, {"type": "message", "from": A, "to": B, "text": text})
        return recv_frame(b_sock)["text"]

    def secure(text):
        send_message(a_sock, a_channel, text)
        return receive_message(b_sock, b_channel).text

    def check(sent, received):
        assert sent == received

    def check_insecure(sent, received):
        assert recv_frame(a_sock)["ok"]  # the baseline server also answers the sender
        check(sent, received)

    for size in sizes:
        if size <= MB:
            text = base64.b64encode(os.urandom(size)).decode()[:size]
            yield Measurement("Send message through the server", "Insecure baseline", size, insecure,
                              lambda t=text: t, check_insecure, repeat=False)
            yield Measurement("Send message through the server", "Our protocol", size, secure,
                              lambda t=text: t, check, repeat=False)


def file_measurements(sizes, a_sock, b_sock, a_channel, b_channel, folder, pharmacy):
    inbox = folder / "inbox"
    inbox.mkdir()

    def insecure(path):
        received = pharmacy.submit(receive_insecure_file, b_sock, inbox)
        send_insecure_file(a_sock, path)
        return received.result()

    def secure(path):
        received = pharmacy.submit(receive_file, b_sock, b_channel, inbox)
        send_file(a_sock, a_channel, path)
        return received.result().path

    def check(sent, received):
        assert received.read_bytes() == sent.read_bytes()
        received.unlink()

    for size in sizes:
        path = folder / f"made-up-{size}.bin"
        path.write_bytes(os.urandom(size))
        for variant, call in (("Insecure baseline", insecure), ("Our protocol", secure)):
            yield Measurement("Send file through the server", variant, size, call, lambda p=path: p, check, repeat=False)


# The baseline has no file transfer, so this is a fair equivalent: the same
# chunk size and the same server, with no hash, encryption, signature or checks.

def send_insecure_file(sock, path):
    chunks = count_chunks(path.stat().st_size)
    with open(path, "rb") as file:
        send_frame(sock, {"type": "message", "from": A, "to": B, "text": json.dumps([path.name, chunks])})
        for _ in range(chunks):
            text = base64.b64encode(file.read(CHUNK_SIZE)).decode()
            send_frame(sock, {"type": "message", "from": A, "to": B, "text": text})
    for _ in range(chunks + 1):
        assert recv_frame(sock)["ok"]


def receive_insecure_file(sock, folder):
    name, chunks = json.loads(recv_frame(sock)["text"])
    with open(folder / name, "wb") as file:
        for _ in range(chunks):
            file.write(base64.b64decode(recv_frame(sock)["text"]))
    return folder / name


# ---------- Measuring ----------

def timed_run(item, calls):
    """Return seconds per call. Preparing and checking are not timed."""
    prepared = [item.prepare() for _ in range(calls)]
    results = []
    started = perf_counter()
    for value in prepared:
        results.append(item.call(value))
    seconds = perf_counter() - started
    for value, result in zip(prepared, results):
        item.clean_up(value, result)
    return seconds / calls


def measure_time(item, settings):
    for _ in range(settings.warmups):
        estimate = timed_run(item, 1)
    calls = 1
    if item.repeat and estimate < SHORTEST_RUN:
        calls = min(1000, math.ceil(SHORTEST_RUN / estimate))
        timed_run(item, calls)  # warm up again at the real length
    gc.collect()
    return [{"operation": item.operation, "variant": item.variant, "size_bytes": item.size, "run": run,
             "calls_in_run": calls, "seconds_per_call": timed_run(item, calls)}
            for run in range(1, settings.runs + 1)]


def measure_memory(item, settings):
    """Peak extra memory during one call. MEMORY_LIMITS says what tracemalloc cannot see."""
    rows = []
    for run in range(1, settings.memory_runs + 1):
        prepared = item.prepare()
        gc.collect()
        tracemalloc.start()
        try:
            result = item.call(prepared)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        item.clean_up(prepared, result)
        rows.append({"operation": item.operation, "variant": item.variant, "size_bytes": item.size,
                     "run": run, "peak_bytes": peak})
    return rows


def measure_all(settings, measure):
    """Use new keys and a new server, then measure everything once."""
    ca_key, ca_cert = create_ca()
    a, b = (make_identity(name, ca_key, ca_cert) for name in (A, B))
    rows = []
    for item in itertools.chain(algorithm_measurements(settings.sizes),
                                protocol_measurements(settings.sizes, a, b, ca_key),
                                network_measurements(settings.sizes, a, b)):
        print(f"  {item.operation}, {item.variant}, {show_size(item.size)}", file=sys.stderr)
        rows += measure(item, settings)
    return rows


def make_identity(name, ca_key, ca_cert):
    key = Ed25519PrivateKey.generate()
    return Identity(name, issue_certificate(name, key.public_key(), ca_key), key, ca_cert)


def identify(row):
    return row["operation"], row["variant"], row["size_bytes"]


def summarise(rows):
    """Mean, median and standard deviation of every run. No run is left out."""
    summary = []
    for (operation, variant, size), group in itertools.groupby(rows, identify):  # rows are already in order
        group = list(group)
        seconds = [row["seconds_per_call"] for row in group]
        summary.append({
            "operation": operation, "variant": variant, "size_bytes": size,
            "mean_seconds": statistics.mean(seconds), "median_seconds": statistics.median(seconds),
            "stdev_seconds": statistics.stdev(seconds), "min_seconds": min(seconds), "max_seconds": max(seconds),
            "runs": len(seconds), "calls_in_run": group[0]["calls_in_run"],
        })
    return summary


# ---------- Details of this computer ----------

def environment(settings):
    """No user name or computer name, because these results are shared."""
    return {
        "measured_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": settings.name,
        "timed_runs": settings.runs,
        "warmup_calls": settings.warmups,
        "memory_runs": settings.memory_runs,
        "operating_system": platform.platform(),
        "processor": processor_name(),
        "logical_processors": os.cpu_count(),
        "memory_gb": total_memory_gb(),
        "python": f"{platform.python_implementation()} {platform.python_version()}",
        "cryptography": cryptography.__version__,
        "openssl": backend.openssl_version_text(),
        "code_version": code_version(),
    }


def processor_name():
    try:
        if sys.platform == "win32":
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        if sys.platform == "darwin":
            return _run("sysctl", "-n", "machdep.cpu.brand_string")
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return platform.processor() or "unknown"


def total_memory_gb():
    try:
        if sys.platform == "win32":
            import ctypes
            kilobytes = ctypes.c_ulonglong()
            ctypes.windll.kernel32.GetPhysicallyInstalledSystemMemory(ctypes.byref(kilobytes))
            return round(kilobytes.value / 1024 ** 2, 1) or "unknown"
        return round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3, 1)
    except (AttributeError, OSError, ValueError):
        return "unknown"


def code_version():
    try:
        changed = _run("git", "status", "--porcelain", "--", "*.py")
        return _run("git", "rev-parse", "--short", "HEAD") + (" plus uncommitted code changes" if changed else "")
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _run(*command):
    return subprocess.run(command, cwd=Path(__file__).parent, capture_output=True, text=True, check=True).stdout.strip()


# ---------- Tables ----------

MEMORY_LIMITS = """Memory was measured with Python's `tracemalloc`, in a separate pass after all timing
had finished, because it slows the code down. The figure is the highest extra memory
during one call, on top of what was already in use.

**What `tracemalloc` cannot see:**

- memory used inside the `cryptography` library and OpenSSL (written in Rust and C),
  except for results they hand back to Python
- the operating system's network buffers and file cache
- the memory of Python itself, loaded libraries and thread stacks

So the real memory use of the program is higher. Use these figures to compare versions
and sizes, not as the total. For messages and files through the server, the figure covers
the sender, the server and the receiver together, because all three run in one program."""


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def show_size(size):
    if size == "":
        return "-"
    return f"{size // MB} MB" if size >= MB else f"{size // KB} KB"


def show_number(value):
    """Three significant figures, without 1.23e+03."""
    return f"{value:,.0f}" if value >= 100 else f"{value:.3g}"


def show_time(seconds):
    if seconds >= 1:
        return f"{show_number(seconds)} s"
    return f"{show_number(seconds * 1e3)} ms" if seconds >= 1e-3 else f"{show_number(seconds * 1e6)} µs"


def show_memory(value):
    return f"{show_number(value / MB)} MB" if value >= MB else f"{show_number(value / KB)} KB"


def table(headings, rows):
    lines = ["| " + " | ".join(headings) + " |", "|" + "---|" * len(headings)]
    return "\n".join(lines + ["| " + " | ".join(map(str, row)) + " |" for row in rows])


def comparison(values, show, first, second, *operations):
    """One row for each operation and size, with both variants side by side."""
    rows = []
    for (operation, variant, size), value in values.items():
        if operation in operations and variant == first:
            other = values[operation, second, size]
            rows.append([operation, show_size(size), show(value), show(other), show_number(other / value)])
    return table(["Operation", "Size", first, second, f"{second} ÷ {first}"], rows)


def write_tables(path, summary, memory, details):
    median = {identify(row): row["median_seconds"] for row in summary}
    peak = {}
    for row in memory:
        peak[identify(row)] = max(row["peak_bytes"], peak.get(identify(row), 0))
    through_server = ("Send message through the server", "Send file through the server")
    path.write_text(f"""# Benchmark results

Made by `benchmark.py` from `timings_raw.csv` and `memory_raw.csv`. Do not edit the numbers
by hand: run it again instead.

## This computer

{table(["Detail", "Value"], [[name.replace("_", " "), value] for name, value in details.items()])}

## How to read the results

- Each measurement was warmed up, then timed {details["timed_runs"]} times with `time.perf_counter`.
- Very fast operations were repeated within one run ("calls"), and the time was divided by the calls.
- No run was removed. The comparisons use the median, because one slow run changes it less than the mean.
- Everything ran on one computer, so there is no real network delay. 1 KB = 1,024 bytes.
- The baseline has no handshake and no file transfer. Its file figures use a plain sender written for
  this benchmark: the same chunks and server, with no hash, encryption, signature or checks.
- The server's printing of whole baseline messages was switched off, because it would slow only the baseline.
- Messages are at most 1 MB, so larger sizes are measured for single algorithms and for files.
- File times do not include the handshake, which is listed separately.

## Security cost: insecure baseline and our protocol (median time)

{comparison(median, show_time, "Insecure baseline", "Our protocol", *through_server)}

## Algorithm choice: Ed25519 and RSA-3072 (median time)

RSA uses PSS padding for signatures and OAEP for encrypting a key, both with SHA-256.

{comparison(median, show_time, "Ed25519", "RSA-3072", "Generate key pair", "Sign", "Verify")}

X25519 generates a key pair in {show_time(median["Generate key pair", "X25519", ""])}.

{table(["Sharing a secret", "Median time"],
       [[variant, show_time(value)] for (operation, variant, _), value in median.items() if operation == "Share a secret"])}

These are not equal in security. X25519 with a new key each time protects old sessions if a
long-term key is stolen. Encrypting a key with a long-term RSA key does not.

{table(["Size in bytes", "Ed25519", "X25519", "RSA-3072"], key_sizes())}

## Peak memory

{MEMORY_LIMITS}

{comparison(peak, show_memory, "Insecure baseline", "Our protocol", *through_server)}

This is the highest of {details["memory_runs"]} run(s). Other operations are in `memory_raw.csv`.

## All timings

{table(["Operation", "Variant", "Size", "Mean", "Median", "Standard deviation", "Runs", "Calls"],
       [[row["operation"], row["variant"], show_size(row["size_bytes"]), show_time(row["mean_seconds"]),
         show_time(row["median_seconds"]), show_time(row["stdev_seconds"]), row["runs"], row["calls_in_run"]]
        for row in summary])}
""", encoding="utf-8")


def key_sizes():
    """Measured from real keys, not typed in."""
    ed, x, rsa_private = Ed25519PrivateKey.generate(), X25519PrivateKey.generate(), rsa_key()

    def public(key):
        return len(key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))

    return [["Public key (DER format)", public(ed), public(x), public(rsa_private)],
            ["Signature", len(ed.sign(b"")), "-", len(rsa_private.sign(b"", PSS, hashes.SHA256()))],
            ["Encrypted 32-byte key", "-", "-", len(rsa_private.public_key().encrypt(bytes(32), OAEP))]]


# ---------- Graphs ----------

BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"  # distinct for colour-blind readers
INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"
OURS, OTHER, THIRD = {"color": BLUE, "marker": "o"}, {"color": ORANGE, "marker": "s"}, {"color": AQUA, "marker": "^"}
LINE = {"linewidth": 2, "markersize": 8, "markeredgecolor": "white"}


def draw_graphs(folder, summary, memory, details):
    import matplotlib
    matplotlib.use("Agg")  # draw to files, without opening a window
    import matplotlib.pyplot as plt
    from matplotlib.ticker import FixedLocator, FuncFormatter, NullLocator

    plt.rcParams.update({
        "font.size": 10, "text.color": INK, "axes.labelcolor": MUTED, "axes.edgecolor": GRID,
        "xtick.color": MUTED, "ytick.color": MUTED, "axes.titlesize": 11, "axes.titlelocation": "left",
        "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": GRID,
        "axes.axisbelow": True, "savefig.dpi": 160, "legend.frameon": False,
    })
    folder.mkdir(exist_ok=True)
    plain_numbers = FuncFormatter(lambda value, _: f"{value:,g}")
    note = (f"Median of {details['timed_runs']} runs. Thin vertical bars show the fastest and slowest run. "
            "One computer, no real network.")

    def size_axis(axis, sizes):
        axis.set_xscale("log")
        axis.xaxis.set_major_locator(FixedLocator(sizes))
        axis.xaxis.set_minor_locator(NullLocator())
        axis.xaxis.set_major_formatter(FuncFormatter(lambda value, _: show_size(round(value))))
        axis.set_xlabel("Size (log scale)")

    def time_lines(axis, *lines):
        for operation, variant, label, style in lines:
            rows = [row for row in summary if identify(row)[:2] == (operation, variant)]
            sizes = [row["size_bytes"] for row in rows]
            middle, low, high = ([row[f"{name}_seconds"] * 1e3 for row in rows] for name in ("median", "min", "max"))
            spread = [[m - l for m, l in zip(middle, low)], [h - m for m, h in zip(middle, high)]]
            axis.errorbar(sizes, middle, yerr=spread, label=label, elinewidth=1, capsize=3, **style, **LINE)
        axis.set_yscale("log")
        axis.yaxis.set_major_formatter(plain_numbers)
        axis.legend()
        size_axis(axis, sizes)

    def save(figure, name, title, note):
        figure.suptitle(title, x=0.01, ha="left", fontsize=13, fontweight="bold")
        figure.text(0.01, 0.01, note, color=MUTED, fontsize=8)
        figure.tight_layout(rect=(0, 0.04, 1, 0.98))
        figure.savefig(folder / name)
        plt.close(figure)

    for name, operation, title in (("messages.png", "Send message through the server", "Time to send a message"),
                                   ("files.png", "Send file through the server", "Time to send a file")):
        figure, axis = plt.subplots(figsize=(8, 5))
        time_lines(axis, (operation, "Insecure baseline", "Insecure baseline", OTHER),
                   (operation, "Our protocol", "Our protocol", OURS))
        axis.set_ylabel("Time in ms (log scale)")
        save(figure, name, title, note)

    figure, axes = plt.subplots(1, 2, figsize=(10, 5), sharey=True)
    for axis, operation in zip(axes, ("Sign", "Verify")):
        time_lines(axis, (operation, "Ed25519", "Ed25519 (our choice)", OURS), (operation, "RSA-3072", "RSA-3072", OTHER))
        axis.set_title(operation)
    axes[0].set_ylabel("Time in ms (log scale)")
    save(figure, "signatures.png", "Time to sign and verify: Ed25519 and RSA-3072", note)

    figure, axis = plt.subplots(figsize=(8, 5))
    time_lines(axis, ("Encrypt", "AES-256-GCM", "AES-256-GCM encrypt", OURS), ("Sign", "Ed25519", "Ed25519 sign", OTHER),
               ("Verify", "Ed25519", "Ed25519 verify", THIRD))
    axis.set_ylabel("Time in ms (log scale)")
    save(figure, "encryption_and_signatures.png", "Time to encrypt, sign and verify the same data", note)

    figure, axis = plt.subplots(figsize=(9, 4.5))
    rows = [row for row in summary if row["operation"] in ("Generate key pair", "Share a secret")][::-1]
    for label, style, is_rsa in (("Our choice", OURS, False), ("RSA-3072", OTHER, True)):
        points = [(row["median_seconds"], place) for place, row in enumerate(rows) if ("RSA" in row["variant"]) == is_rsa]
        axis.scatter([seconds * 1e3 for seconds, _ in points], [place for _, place in points], s=70, label=label, **style)
        for seconds, place in points:
            axis.annotate(show_time(seconds), (seconds * 1e3, place), xytext=(9, 0), textcoords="offset points", va="center")
    axis.set_yticks(range(len(rows)))
    axis.set_yticklabels([row["variant"] if row["operation"] == "Share a secret" else f"{row['variant']} make key pair"
                          for row in rows], color=INK)
    axis.set_xscale("log")
    axis.margins(x=0.15, y=0.12)
    axis.xaxis.set_major_formatter(plain_numbers)
    axis.set_xlabel("Time in ms (log scale)")
    axis.legend(loc="lower right")
    save(figure, "keys.png", "Time to make keys and share a secret",
         f"Median of {details['timed_runs']} runs. Standard deviations are in summary.md.")

    figure, axis = plt.subplots(figsize=(8, 5))
    for variant, style in (("Insecure baseline", OTHER), ("Our protocol", OURS)):
        peak = {}
        for row in memory:
            if identify(row)[:2] == ("Send file through the server", variant):
                peak[row["size_bytes"]] = max(row["peak_bytes"] / MB, peak.get(row["size_bytes"], 0))
        axis.plot(list(peak), list(peak.values()), label=variant, **style, **LINE)
    size_axis(axis, list(peak))
    axis.set_ylim(bottom=0)
    axis.set_ylabel("Peak memory in MB")
    axis.legend()
    save(figure, "memory.png", "Peak Python memory while sending a file",
         "Sender, server and receiver together. tracemalloc cannot see memory inside OpenSSL or the operating system.")


# ---------- Running everything ----------

def run(settings, folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    details = environment(settings)
    print("Timing (please do not use the computer until this finishes)", file=sys.stderr)
    timings = measure_all(settings, measure_time)
    print("Measuring memory", file=sys.stderr)
    memory = measure_all(settings, measure_memory)

    summary = summarise(timings)
    write_csv(folder / "timings_raw.csv", timings)
    write_csv(folder / "timings_summary.csv", summary)
    write_csv(folder / "memory_raw.csv", memory)
    (folder / "environment.json").write_text(json.dumps(details, indent=2) + "\n", encoding="utf-8")
    write_tables(folder / "summary.md", summary, memory, details)
    draw_graphs(folder / "graphs", summary, memory, details)


def main():
    parser = argparse.ArgumentParser(description="Measure the time and memory used by our protocol.")
    parser.add_argument("--quick", action="store_true", help="a short check; do not use its numbers in the report")
    parser.add_argument("--output", type=Path, help="another folder for the results")
    args = parser.parse_args()
    folder = args.output or (RESULTS / "quick" if args.quick else RESULTS)
    started = perf_counter()
    run(QUICK if args.quick else FULL, folder)
    print(f"Saved in {folder} after {perf_counter() - started:.0f} seconds. Start with summary.md.")


if __name__ == "__main__":
    main()
