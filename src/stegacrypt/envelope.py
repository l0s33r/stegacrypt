"""Versioned cryptographic framing; no image or filesystem dependencies."""

from __future__ import annotations

import hmac
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import DecryptionError, FormatError
from .keys import fingerprint

MAGIC = b"SGC"
VERSION = 2
SUITE = 1  # RSA-OAEP-SHA256 + AES-256-GCM
NONCE_BYTES = 12
TAG_BYTES = 16
MAX_PAYLOAD_BYTES = 8 * 1024 * 1024
# magic, version, suite, wrapped key bytes, sealed bytes, SHA-256 recipient id
V2_HEADER = struct.Struct(">3sBBHI32s")
V1_HEADER = struct.Struct(">3sBH")
WRAPPED_LENGTHS = (256, 384, 512)


@dataclass(frozen=True)
class Envelope:
    version: int
    wrapped_key: bytes
    nonce: bytes
    sealed: bytes
    aad: bytes
    recipient: bytes | None

    @property
    def plaintext_bytes(self) -> int:
        return len(self.sealed) - TAG_BYTES


def overhead(key_bits: int) -> int:
    return V2_HEADER.size + key_bits // 8 + NONCE_BYTES + TAG_BYTES


def _oaep() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def seal(message: bytes, public_key: rsa.RSAPublicKey) -> bytes:
    """Produce a v2 authenticated envelope using fresh randomness for every seal."""
    import os

    if len(message) > MAX_PAYLOAD_BYTES - overhead(public_key.key_size):
        raise FormatError("message is too large")
    nonce = os.urandom(NONCE_BYTES)
    key = AESGCM.generate_key(bit_length=256)
    wrapped = public_key.encrypt(key, _oaep())
    header = V2_HEADER.pack(
        MAGIC, VERSION, SUITE, len(wrapped), len(message) + TAG_BYTES, fingerprint(public_key)
    )
    aad = header + wrapped
    return aad + nonce + AESGCM(key).encrypt(nonce, message, aad)


def parse(data: bytes) -> Envelope:
    """Parse a bounded buffer with exact length validation before cryptography.

    v1 envelopes from the previous 2.x release are read-only compatible.
    """
    if len(data) > MAX_PAYLOAD_BYTES or len(data) < 4 or data[:3] != MAGIC:
        raise FormatError("not a supported stegacrypt envelope")
    version = data[3]
    if version == VERSION:
        if len(data) < V2_HEADER.size:
            raise FormatError("truncated v2 header")
        _, _, suite, wrapped_size, sealed_size, recipient = V2_HEADER.unpack_from(data)
        if suite != SUITE:
            raise FormatError(f"unsupported cryptographic suite: {suite}")
        offset = V2_HEADER.size
    elif version == 1:
        if len(data) < V1_HEADER.size:
            raise FormatError("truncated v1 header")
        _, _, wrapped_size = V1_HEADER.unpack_from(data)
        offset = V1_HEADER.size
        sealed_size = len(data) - offset - wrapped_size - NONCE_BYTES
        recipient = None
    else:
        raise FormatError(f"unsupported envelope version: {version}")
    if wrapped_size not in WRAPPED_LENGTHS or sealed_size < TAG_BYTES:
        raise FormatError("invalid envelope component length")
    end = offset + wrapped_size
    if end + NONCE_BYTES + sealed_size != len(data):
        raise FormatError("truncated or trailing envelope data")
    return Envelope(
        version,
        data[offset:end],
        data[end : end + NONCE_BYTES],
        data[end + NONCE_BYTES :],
        data[:end],
        recipient,
    )


def open_envelope(data: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    env = parse(data)
    if len(env.wrapped_key) != private_key.key_size // 8 or (
        env.recipient is not None
        and not hmac.compare_digest(env.recipient, fingerprint(private_key.public_key()))
    ):
        raise DecryptionError("this envelope is not addressed to the supplied key")
    try:
        key = private_key.decrypt(env.wrapped_key, _oaep())
        return AESGCM(key).decrypt(env.nonce, env.sealed, env.aad)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("envelope authentication failed; wrong key or damaged data") from exc
