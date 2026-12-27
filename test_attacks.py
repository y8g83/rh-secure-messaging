"""Run with: python -m unittest -v"""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from attack_demo import ATTACKS, run


class AttackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        with contextlib.redirect_stdout(io.StringIO()):
            cls.results = run(list(ATTACKS), folder=cls.folder)

    def outcomes(self, attack, version):
        return [r for r in self.results if r.attack == attack and r.version == version]

    def test_every_attack_works_on_the_baseline(self):
        for attack in ("Eavesdropping", "Man-in-the-middle: change a message", "Pretending to be a department",
                       "Replay"):
            with self.subTest(attack):
                self.assertEqual([r.attack_worked for r in self.outcomes(attack, "Insecure baseline")], [True])

    def test_every_attack_fails_on_our_protocol(self):
        expected = {
            "Eavesdropping": ["only ciphertext"],
            "Man-in-the-middle: change a message": ["bad tag"],
            "Man-in-the-middle: swap a key": ["bad signature"],
            "Man-in-the-middle: fake certificate": ["not signed by the RH CA"],
            "Pretending to be a department": ["bad signature"],
            "Replay": ["wrong sequence number", "wrong session"],
        }
        for attack, reasons in expected.items():
            with self.subTest(attack):
                found = self.outcomes(attack, "Our protocol")
                self.assertEqual([r.attack_worked for r in found], [False] * len(reasons))
                for result, reason in zip(found, reasons):
                    self.assertIn(reason, result.what_happened)

    def test_attacker_never_sees_the_secret_on_our_protocol(self):
        for result in self.results:
            if result.version == "Our protocol":
                self.assertNotIn("500 mg", result.seen_by_attacker)

    def test_evidence_is_saved(self):
        text = (self.folder / "evidence.md").read_text(encoding="utf-8")
        self.assertEqual(text.count("| Our protocol |"), 7)
        self.assertEqual(len((self.folder / "attack_log.jsonl").read_text(encoding="utf-8").splitlines()),
                         len(self.results))


if __name__ == "__main__":
    unittest.main()
