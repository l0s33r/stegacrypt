"""Output publication and key-file behavior."""

import os
import tempfile
import unittest
from pathlib import Path

from stegacrypt import keys
from stegacrypt.errors import CapacityError, KeyFileError, OutputError
from stegacrypt.storage import atomic_write, protect_inputs, read_bounded, write_bytes


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)

    def test_no_clobber_and_force(self):
        output = self.folder / "output"
        write_bytes(output, b"first")
        with self.assertRaises(OutputError):
            write_bytes(output, b"second")
        self.assertEqual(output.read_bytes(), b"first")
        write_bytes(output, b"second", force=True)
        self.assertEqual(output.read_bytes(), b"second")

    def test_failed_write_leaves_existing_file(self):
        output = self.folder / "output"
        write_bytes(output, b"first")

        def failure(stream):
            stream.write(b"partial")
            raise OSError("simulated write error")

        with self.assertRaises(OutputError):
            atomic_write(output, failure, force=True)
        self.assertEqual(output.read_bytes(), b"first")
        self.assertEqual(list(self.folder.glob("*.part")), [])

    def test_input_alias_rejected(self):
        source = self.folder / "source"
        source.write_bytes(b"x")
        alias = self.folder / "alias"
        os.link(source, alias)
        with self.assertRaises(OutputError):
            protect_inputs(alias, (source,))

    def test_symlink_output_rejected(self):
        source, alias = self.folder / "source", self.folder / "alias"
        source.write_bytes(b"x")
        try:
            alias.symlink_to(source)
        except OSError:
            self.skipTest("symlink creation unavailable")
        with self.assertRaises(OutputError):
            write_bytes(alias, b"bad", force=True)
        self.assertEqual(source.read_bytes(), b"x")

    def test_bounded_read(self):
        source = self.folder / "data"
        source.write_bytes(b"1234")
        self.assertEqual(read_bounded(source, 4), b"1234")
        with self.assertRaises(CapacityError):
            read_bounded(source, 3)

    def test_protected_keys_and_identity(self):
        private, public = keys.generate_keypair(
            "recipient", self.folder, bits=2048, passphrase=b"test-only"
        )
        self.assertTrue(keys.is_encrypted(private))
        with self.assertRaises(KeyFileError):
            keys.load_private_key(private, b"wrong")
        self.assertEqual(
            keys.fingerprint(keys.load_public_key(public)),
            keys.fingerprint(keys.load_private_key(private, b"test-only").public_key()),
        )
        with self.assertRaises(KeyFileError):
            keys.generate_keypair("recipient", self.folder, bits=2048)
        if os.name == "posix":
            self.assertEqual(private.stat().st_mode & 0o777, 0o600)

    def test_invalid_key_name_and_size(self):
        for name, bits in (("../escape", 2048), ("ok", 1024)):
            with self.subTest(name=name, bits=bits), self.assertRaises(KeyFileError):
                keys.generate_keypair(name, self.folder, bits=bits)
