"""Framing tests exercise both formats independently of image I/O."""

import os
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from stegacrypt import envelope
from stegacrypt.errors import DecryptionError, FormatError


class EnvelopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.public = cls.private.public_key()

    def test_round_trip_binary(self):
        for data in (b"", b"hello", b"\x00\xff\x80", os.urandom(4096)):
            with self.subTest(length=len(data)):
                blob = envelope.seal(data, self.public)
                self.assertEqual(len(blob), len(data) + envelope.overhead(2048))
                self.assertEqual(envelope.open_envelope(blob, self.private), data)
                self.assertEqual(envelope.parse(blob).plaintext_bytes, len(data))

    def test_fresh_randomness(self):
        self.assertNotEqual(
            envelope.seal(b"same", self.public), envelope.seal(b"same", self.public)
        )

    def test_wrong_key_same_size(self):
        with self.assertRaises(DecryptionError):
            envelope.open_envelope(envelope.seal(b"x", self.public), self.other)

    def test_mutations_fail_closed(self):
        blob = envelope.seal(b"payload", self.public)
        for byte in (0, 3, 4, 6, 10, 15, envelope.V2_HEADER.size, len(blob) - 20, len(blob) - 1):
            damaged = bytearray(blob)
            damaged[byte] ^= 0x80
            with self.subTest(byte=byte):
                with self.assertRaises((DecryptionError, FormatError)):
                    envelope.open_envelope(bytes(damaged), self.private)

    def test_truncation_and_trailing_bytes(self):
        blob = envelope.seal(b"payload", self.public)
        for bad in (b"", blob[:3], blob[:15], blob[:-1], blob + b"x"):
            with self.subTest(length=len(bad)), self.assertRaises(FormatError):
                envelope.parse(bad)

    def test_forged_length_rejected(self):
        blob = bytearray(envelope.seal(b"payload", self.public))
        # Header: SGC | version | suite | key size | sealed size | recipient
        blob[7:11] = b"\xff\xff\xff\xff"
        with self.assertRaises(FormatError):
            envelope.parse(bytes(blob))

    def test_v1_compatibility_independent_fixture(self):
        aes = AESGCM.generate_key(bit_length=256)
        wrapped = self.public.encrypt(
            aes,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        header = b"SGC\x01" + len(wrapped).to_bytes(2, "big") + wrapped
        nonce = os.urandom(12)
        old = header + nonce + AESGCM(aes).encrypt(nonce, b"legacy", header)
        self.assertEqual(envelope.open_envelope(old, self.private), b"legacy")
        self.assertIsNone(envelope.parse(old).recipient)
