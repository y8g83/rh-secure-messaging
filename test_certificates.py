"""Run with: python -m unittest -v"""
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from certificates import (
    CertificateError, create_all, create_ca, file_name, issue_certificate,
    load_certificate, load_private_key, verify_certificate,
)
from department import DEPARTMENTS


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.ca_key, self.ca_cert = create_ca()
        self.public_key = Ed25519PrivateKey.generate().public_key()

    def assert_rejected(self, reason, cert, name="Pharmacy", now=None):
        with self.assertRaisesRegex(CertificateError, reason):
            verify_certificate(cert, name, self.ca_cert, now)

    def test_valid_certificate_is_accepted(self):
        cert = issue_certificate("Pharmacy", self.public_key, self.ca_key)
        self.assertEqual(verify_certificate(cert, "Pharmacy", self.ca_cert), self.public_key)

    def test_untrusted_certificate_is_rejected(self):
        # The attacker's CA has the same name as ours but a different key
        fake_ca_key, _ = create_ca()
        cert = issue_certificate("Pharmacy", self.public_key, fake_ca_key)
        self.assert_rejected("untrusted", cert)

    def test_expired_certificate_is_rejected(self):
        start = datetime.now(timezone.utc) - timedelta(days=10)
        cert = issue_certificate("Pharmacy", self.public_key, self.ca_key, start=start, days=5)
        self.assert_rejected("expired", cert)

    def test_wrong_name_is_rejected(self):
        cert = issue_certificate("Finance Department", self.public_key, self.ca_key)
        self.assert_rejected("wrong name", cert)

    def test_not_yet_valid_certificate_is_rejected(self):
        start = datetime.now(timezone.utc) + timedelta(days=1)
        cert = issue_certificate("Pharmacy", self.public_key, self.ca_key, start=start)
        self.assert_rejected("not valid yet", cert)

    def test_expired_ca_is_rejected(self):
        # The department certificate outlives the CA, so only the CA has expired
        cert = issue_certificate("Pharmacy", self.public_key, self.ca_key, days=20 * 365)
        self.assert_rejected("expired", cert, now=datetime.now(timezone.utc) + timedelta(days=10 * 365))

    def test_ca_certificate_is_not_a_department(self):
        self.assert_rejected("not a department", self.ca_cert, name="RH Certificate Authority")


class FileTests(unittest.TestCase):
    def test_every_department_gets_a_matching_key_and_certificate(self):
        with tempfile.TemporaryDirectory() as folder:
            create_all(folder)
            ca_cert = load_certificate(Path(folder, "ca.crt"))
            for name in DEPARTMENTS:
                with self.subTest(name):
                    cert = load_certificate(Path(folder, f"{file_name(name)}.crt"))
                    key = load_private_key(Path(folder, f"{file_name(name)}.key"))
                    self.assertEqual(verify_certificate(cert, name, ca_cert), key.public_key())

    def test_existing_keys_are_not_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            create_all(folder)
            before = Path(folder, "ca.key").read_bytes()
            with self.assertRaises(FileExistsError):
                create_all(folder)
            self.assertEqual(Path(folder, "ca.key").read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
