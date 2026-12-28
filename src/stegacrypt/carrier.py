"""Bounded PNG carrier codec. LSB embedding is deliberately simple and inspectable."""

from __future__ import annotations

import io
from pathlib import Path

from PIL import Image, UnidentifiedImageError

from .envelope import MAX_PAYLOAD_BYTES
from .errors import CapacityError, FormatError
from .storage import atomic_write, read_bounded

MAX_PIXELS = 12_000_000
MAX_IMAGE_BYTES = 64 * 1024 * 1024
HEADER_BITS = 32
COVER_FORMATS = ("PNG", "JPEG", "BMP", "WEBP")


def _rgb_capacity(width: int, height: int) -> int:
    return max(0, (width * height * 3 - HEADER_BITS) // 8)


def capacity(image: Image.Image) -> int:
    return min(MAX_PAYLOAD_BYTES, _rgb_capacity(*image.size))


def load_image(path: Path, *, carrier: bool = False) -> Image.Image:
    """Read only the allowlisted decoders and bounded images; reject animation."""
    data = read_bounded(Path(path), MAX_IMAGE_BYTES)
    try:
        with Image.open(io.BytesIO(data), formats=("PNG",) if carrier else COVER_FORMATS) as source:
            if source.width * source.height > MAX_PIXELS:
                raise CapacityError(f"image exceeds the {MAX_PIXELS:,}-pixel limit")
            if getattr(source, "n_frames", 1) != 1:
                raise FormatError("animated images are not supported")
            if carrier and source.mode not in ("RGB", "RGBA"):
                raise FormatError("carrier must be an RGB or RGBA PNG")
            source.load()
            has_alpha = "A" in source.getbands() or "transparency" in source.info
            image = source.convert("RGBA" if has_alpha else "RGB")
            image.info.clear()  # avoid copying incidental source metadata
            return image
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, SyntaxError) as exc:
        raise FormatError(f"cannot decode supported image: {path}") from exc


def _positions(total: int, length: int) -> range:
    """Compatibility layout: fixed stride after the 32-bit size prefix."""
    bits = length * 8
    stride = (total - HEADER_BITS) // bits
    return range(HEADER_BITS, HEADER_BITS + stride * bits, stride)


def _planes(image: Image.Image) -> tuple[Image.Image, Image.Image | None]:
    if image.width * image.height > MAX_PIXELS:
        raise CapacityError("image exceeds the pixel limit")
    alpha = image.getchannel("A") if image.mode == "RGBA" else None
    return image.convert("RGB"), alpha


def embed(image: Image.Image, data: bytes) -> Image.Image:
    rgb, alpha = _planes(image)
    if not data or len(data) > capacity(rgb):
        raise CapacityError("envelope does not fit in this image")
    pixels = bytearray(rgb.tobytes())
    header = len(data).to_bytes(4, "big")
    for idx in range(HEADER_BITS):
        pixels[idx] = (pixels[idx] & 0xFE) | ((header[idx // 8] >> (7 - idx % 8)) & 1)
    for idx, position in enumerate(_positions(len(pixels), len(data))):
        pixels[position] = (pixels[position] & 0xFE) | ((data[idx // 8] >> (7 - idx % 8)) & 1)
    result = Image.frombytes("RGB", rgb.size, bytes(pixels))
    if alpha is not None:
        result.putalpha(alpha)
    return result


def extract(image: Image.Image) -> bytes:
    rgb, _ = _planes(image)
    pixels = rgb.tobytes()
    if len(pixels) < HEADER_BITS:
        raise FormatError("image has no room for a size prefix")
    length = 0
    for value in pixels[:HEADER_BITS]:
        length = (length << 1) | (value & 1)
    if not 0 < length <= capacity(rgb):
        raise FormatError("carrier size prefix is missing or out of bounds")
    result = bytearray(length)
    for idx, position in enumerate(_positions(len(pixels), length)):
        result[idx // 8] |= (pixels[position] & 1) << (7 - idx % 8)
    return bytes(result)


def save_png(image: Image.Image, output: Path, *, force: bool = False) -> None:
    if output.suffix.lower() != ".png":
        raise FormatError("carrier output must have a .png extension")
    atomic_write(output, lambda handle: image.save(handle, format="PNG"), force=force)
