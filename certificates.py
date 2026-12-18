"""RH certificate authority (CA) and department certificates.

A certificate says "this public key belongs to this department" and is signed
by the RH CA. Anyone who has the CA certificate can check that signature.

Create everything with: python certificates.py
"""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID

from department import DEPARTMENTS

CA_NAME = "RH Certificate Authority"
CERTS_DIR = Path(__file__).parent / "certs"


class CertificateError(Exception):
    """The certificate must not be trusted."""


# ---------- Creating certificates ----------

def create_ca():
    """Return a new CA private key and its self-signed certificate."""
    key = Ed25519PrivateKey.generate()
    cert = _build(CA_NAME, key.public_key(), key, is_ca=True, start=None, days=5 * 365)
    return key, cert


def issue_certificate(name, public_key, ca_key, start=None, days=365):
    """Sign a department's certificate. The CA only needs its PUBLIC key."""
    return _build(name, public_key, ca_key, is_ca=False, start=start, days=days)


def _build(name, public_key, ca_key, is_ca, start, days):
    if start is None:
        # One minute ago, in case two computers' clocks differ slightly
        start = datetime.now(timezone.utc) - timedelta(minutes=1)
    return (
        x509.CertificateBuilder()
        .subject_name(_x509_name(name))
        .issuer_name(_x509_name(CA_NAME))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=days))
        # Only the CA may sign other certificates
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), critical=True)
        .sign(ca_key, algorithm=None)  # None because Ed25519 has its own hash built in
    )


def _x509_name(name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


# ---------- Verifying certificates ----------

def verify_certificate(cert, expected_name, ca_cert, now=None):
    """Return the department's public key, or raise CertificateError.

    ca_cert must be our own trusted copy, never one sent by the other side.
    This proves who owns the public key. It does not prove that the sender has
    the matching private key: the signed key exchange in phase 3 does that.
    """
    now = now or datetime.now(timezone.utc)

    # 1. Trusted: was it signed by the RH CA?
    try:
        cert.verify_directly_issued_by(ca_cert)
    except (InvalidSignature, ValueError, TypeError) as error:
        raise CertificateError("untrusted: not signed by the RH CA") from error

    # 2. In date: are both the certificate and the CA valid now?
    for item in (cert, ca_cert):
        if now < item.not_valid_before_utc:
            raise CertificateError("not valid yet")
        if now > item.not_valid_after_utc:
            raise CertificateError("expired")

    # 3. Right name: does it belong to the department we expect?
    if cert.subject != _x509_name(expected_name):
        raise CertificateError(f"wrong name: expected {expected_name!r}")

    # 4. Right kind: a department certificate with an Ed25519 key?
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound as error:
        raise CertificateError("not a department certificate") from error
    public_key = cert.public_key()
    if is_ca or not isinstance(public_key, Ed25519PublicKey):
        raise CertificateError("not a department certificate")

    return public_key


# ---------- Saving and loading ----------

def file_name(name):
    """'Finance Department' -> 'finance_department'"""
    return name.lower().replace(" ", "_")


def create_all(folder=CERTS_DIR):
    """Create the CA and one key and certificate for each department."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    if any(folder.iterdir()):
        raise FileExistsError(f"{folder} is not empty. Delete it first to start again.")

    ca_key, ca_cert = create_ca()
    _save(folder, "ca", ca_key, ca_cert)
    for name in DEPARTMENTS:
        key = Ed25519PrivateKey.generate()
        _save(folder, file_name(name), key, issue_certificate(name, key.public_key(), ca_key))


def load_certificate(path):
    return x509.load_pem_x509_certificate(Path(path).read_bytes())


def load_private_key(path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def _save(folder, stem, key, cert):
    key_bytes = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),  # simple for coursework; a real CA key needs stronger protection
    )
    # 0o600 = only the owner can read it (Mac and Linux; Windows ignores this)
    descriptor = os.open(folder / f"{stem}.key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(key_bytes)
    (folder / f"{stem}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def main():
    try:
        create_all()
    except FileExistsError as error:
        raise SystemExit(str(error))
    ca_cert = load_certificate(CERTS_DIR / "ca.crt")
    for name in DEPARTMENTS:
        verify_certificate(load_certificate(CERTS_DIR / f"{file_name(name)}.crt"), name, ca_cert)
        print(f"Created and verified: {name}")
    print(f"Saved in {CERTS_DIR}. Never share or commit the .key files.")


if __name__ == "__main__":
    main()
