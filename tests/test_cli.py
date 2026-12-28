"""End-to-end execution through the installed module entry point."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from PIL import Image


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.folder = Path(cls.temp.name)
        cls.cover = cls.folder / "cover.jpg"
        Image.new("RGB", (256, 256), (80, 90, 100)).save(cls.cover)
        cls.private = cls.folder / "recipient_private.key"
        cls.public = cls.folder / "recipient_public.key"
        cls.env = {**os.environ, "STEGACRYPT_TEST_PASS": "test-passphrase"}
        result = cls.run_cli(
            "keygen",
            "recipient",
            "--bits",
            "2048",
            "--out-dir",
            cls.folder,
            "--passphrase-env",
            "STEGACRYPT_TEST_PASS",
        )
        if result.returncode:
            raise RuntimeError(result.stderr.decode())

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @classmethod
    def run_cli(cls, *args, input=None):
        return subprocess.run(
            [sys.executable, "-m", "stegacrypt", *map(str, args)],
            input=input,
            capture_output=True,
            env=cls.env,
            check=False,
        )

    def test_round_trip_through_aliases_and_binary_stdout(self):
        carrier = self.folder / "binary.png"
        message = b"\x00\xff\x80secret\n"
        hidden = self.run_cli(
            "encrypt", "-i", self.cover, "-k", self.public, "-o", carrier, "--json", input=message
        )
        self.assertEqual(hidden.returncode, 0, hidden.stderr)
        self.assertEqual(json.loads(hidden.stdout)["message_bytes"], len(message))
        extracted = self.run_cli(
            "decrypt", "-i", carrier, "-k", self.private, "--passphrase-env", "STEGACRYPT_TEST_PASS"
        )
        self.assertEqual(extracted.returncode, 0, extracted.stderr)
        self.assertEqual(extracted.stdout, message)
        self.assertEqual(extracted.stderr, b"")
        inspection = self.run_cli("inspect", carrier, "--json")
        self.assertEqual(inspection.returncode, 0, inspection.stderr)
        self.assertFalse(json.loads(inspection.stdout)["authenticated"])

    def test_capacity_and_exact_size(self):
        result = self.run_cli("capacity", self.cover, "-k", self.public, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        cap = json.loads(result.stdout)["message_bytes"]
        carrier = self.folder / "full.png"
        result = self.run_cli(
            "hide", "-i", self.cover, "-k", self.public, "-o", carrier, input=b"x" * cap
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_cli(
            "hide",
            "-i",
            self.cover,
            "-k",
            self.public,
            "-o",
            self.folder / "oversized.png",
            input=b"x" * (cap + 1),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse((self.folder / "oversized.png").exists())

    def test_failure_does_not_replace_input_or_existing_output(self):
        existing = self.folder / "existing.png"
        existing.write_bytes(b"original")
        result = self.run_cli(
            "hide", "-i", self.cover, "-k", self.public, "-o", existing, "-m", "secret"
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(existing.read_bytes(), b"original")
        carrier = self.folder / "protected.png"
        result = self.run_cli(
            "hide", "-i", self.cover, "-k", self.public, "-o", carrier, "-m", "secret"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        before = carrier.read_bytes()
        wrong = self.run_cli(
            "reveal",
            "-i",
            carrier,
            "-k",
            self.private,
            "--passphrase-env",
            "ABSENT_STEGACRYPT_PASSWORD",
            "-o",
            existing,
            "--force",
        )
        self.assertEqual(wrong.returncode, 1)
        self.assertEqual(existing.read_bytes(), b"original")
        alias = self.run_cli(
            "reveal",
            "-i",
            carrier,
            "-k",
            self.private,
            "--passphrase-env",
            "STEGACRYPT_TEST_PASS",
            "-o",
            carrier,
            "--force",
        )
        self.assertEqual(alias.returncode, 1)
        self.assertEqual(carrier.read_bytes(), before)

    def test_fingerprint_and_version(self):
        result = self.run_cli("fingerprint", self.public)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout.decode(), r"^[0-9a-f]{64}\r?\n$")
        self.assertIn(b"3.0.0", self.run_cli("--version").stdout)

    def test_missing_input_returns_clean_error(self):
        result = self.run_cli("inspect", self.folder / "absent.png")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"stegacrypt:", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)
