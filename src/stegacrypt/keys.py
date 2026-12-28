"""RSA key loading, identity fingerprints, and no-clobber key generation."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .errors import KeyFileError
from .storage import read_bounded, write_bytes

MIN_KEY_BITS = 2048
MAX_KEY_BITS = 4096
DEFAULT_KEY_BITS = 3072
MAX_KEY_BYTES = 64 * 1024


def fingerprint(key: rsa.RSAPublicKey) -> bytes:
    """Full SHA-256 of the DER SubjectPublicKeyInfo, independent of PEM formatting."""
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).digest()


def _validate(key: object, kind: type) -> None:
    if not isinstance(key, kind):
        raise KeyFileError("only RSA keys are supported")
    if key.key_size not in (2048, 3072, 4096):
        raise KeyFileError("supported RSA key sizes: 2048, 3072, 4096 bits")


def load_public_key(path: Path) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(read_bounded(Path(path), MAX_KEY_BYTES))
    except (ValueError, TypeError, OSError, UnsupportedAlgorithm) as exc:
        raise KeyFileError(f"cannot load public RSA key: {path}") from exc
    _validate(key, rsa.RSAPublicKey)
    return key


def load_private_key(path: Path, passphrase: bytes | None = None) -> rsa.RSAPrivateKey:
    try:
        data = read_bounded(Path(path), MAX_KEY_BYTES)
        key = serialization.load_pem_private_key(data, password=passphrase)
    except (ValueError, TypeError, OSError, UnsupportedAlgorithm) as exc:
        raise KeyFileError(
            "cannot load private RSA key: wrong passphrase, invalid key, or unreadable file"
        ) from exc
    _validate(key, rsa.RSAPrivateKey)
    return key


def is_encrypted(path: Path) -> bool:
    return b"ENCRYPTED" in read_bounded(Path(path), MAX_KEY_BYTES)


def generate_keypair(
    name: str,
    directory: Path,
    *,
    bits: int = DEFAULT_KEY_BITS,
    passphrase: bytes | None = None,
) -> tuple[Path, Path]:
    """Create both files without ever overwriting another key.

    If publishing the second file fails, the newly written private file is
    removed only when it still identifies the exact file we created.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", name):
        raise KeyFileError(
            "key name must be 1-80 ASCII letters, digits, dots, underscores or hyphens"
        )
    if bits not in (2048, 3072, 4096):
        raise KeyFileError("supported RSA key sizes: 2048, 3072, 4096 bits")
    private_path = Path(directory) / f"{name}_private.key"
    public_path = Path(directory) / f"{name}_public.key"
    if any(path.exists() or path.is_symlink() for path in (private_path, public_path)):
        raise KeyFileError("one or both key files already exist; choose a different name")
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    algorithm = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, algorithm
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    write_bytes(private_path, private)
    identity = private_path.stat()
    try:
        write_bytes(public_path, public, mode=0o644)
    except Exception:
        if (
            private_path.exists()
            and not private_path.is_symlink()
            and (private_path.stat().st_dev, private_path.stat().st_ino)
            == (identity.st_dev, identity.st_ino)
        ):
            private_path.unlink()
        raise
    return private_path, public_path
