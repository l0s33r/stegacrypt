"""Stable local library API: capacity, inspect, hide, and reveal."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import carrier, envelope, keys
from .errors import CapacityError
from .storage import protect_inputs


@dataclass(frozen=True)
class Capacity:
    width: int
    height: int
    envelope_bytes: int
    message_bytes: int
    overhead_bytes: int

    @property
    def can_encode(self) -> bool:
        return self.envelope_bytes >= self.overhead_bytes


@dataclass(frozen=True)
class Inspection:
    version: int
    plaintext_bytes: int
    recipient_fingerprint: str | None
    authenticated: bool = False


def inspect_carrier(image_path: str | Path) -> Inspection:
    image = carrier.load_image(Path(image_path), carrier=True)
    parsed = envelope.parse(carrier.extract(image))
    return Inspection(
        parsed.version,
        parsed.plaintext_bytes,
        parsed.recipient.hex() if parsed.recipient is not None else None,
    )


def measure(image_path: str | Path, public_key_path: str | Path | None = None) -> Capacity:
    image = carrier.load_image(Path(image_path))
    bits = (
        keys.load_public_key(Path(public_key_path)).key_size
        if public_key_path is not None
        else keys.DEFAULT_KEY_BITS
    )
    available = carrier.capacity(image)
    cost = envelope.overhead(bits)
    return Capacity(*image.size, available, max(0, available - cost), cost)


def hide(
    image_path: str | Path,
    public_key_path: str | Path,
    message: bytes,
    out_path: str | Path,
    force: bool = False,
) -> int:
    image_path, public_key_path, out_path = map(Path, (image_path, public_key_path, out_path))
    protect_inputs(out_path, (image_path, public_key_path))
    public = keys.load_public_key(public_key_path)
    image = carrier.load_image(image_path)
    available = carrier.capacity(image)
    expected = len(message) + envelope.overhead(public.key_size)
    if expected > available:
        raise CapacityError(f"message needs {expected:,} envelope bytes; carrier has {available:,}")
    sealed = envelope.seal(message, public)
    carrier.save_png(carrier.embed(image, sealed), out_path, force=force)
    return len(sealed)


def reveal(
    image_path: str | Path, private_key_path: str | Path, passphrase: bytes | None = None
) -> bytes:
    private = keys.load_private_key(Path(private_key_path), passphrase)
    image = carrier.load_image(Path(image_path), carrier=True)
    return envelope.open_envelope(carrier.extract(image), private)


def max_message_size(image_path: str | Path, public_key_path: str | Path) -> int:
    return measure(image_path, public_key_path).message_bytes
