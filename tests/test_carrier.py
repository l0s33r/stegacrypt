"""Carrier round-trip, limits, and alpha preservation."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from stegacrypt import carrier
from stegacrypt.errors import CapacityError, FormatError


class CarrierTests(unittest.TestCase):
    def test_exact_capacity(self):
        image = Image.new("RGB", (24, 24), (77, 138, 190))
        data = bytes(i % 256 for i in range(carrier.capacity(image)))
        result = carrier.embed(image, data)
        self.assertEqual(carrier.extract(result), data)
        with self.assertRaises(CapacityError):
            carrier.embed(image, data + b"x")

    def test_alpha_and_pixel_difference(self):
        image = Image.new("RGBA", (32, 32), (24, 55, 87, 112))
        result = carrier.embed(image, b"payload")
        self.assertEqual(result.getchannel("A").tobytes(), image.getchannel("A").tobytes())
        self.assertEqual(carrier.extract(result), b"payload")
        self.assertLessEqual(
            max(abs(a - b) for a, b in zip(image.tobytes(), result.tobytes(), strict=True)), 1
        )

    def test_empty_or_tiny(self):
        with self.assertRaises(FormatError):
            carrier.extract(Image.new("RGB", (1, 1)))
        with self.assertRaises(FormatError):
            carrier.extract(Image.new("RGB", (20, 20), (0, 0, 0)))
        with self.assertRaises(CapacityError):
            carrier.embed(Image.new("RGB", (20, 20)), b"")

    def test_forged_prefix_out_of_range(self):
        with self.assertRaises(FormatError):
            carrier.extract(Image.new("RGB", (16, 16), (255, 255, 255)))

    def test_decoder_allowlist_and_png_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wrong.gif"
            Image.new("RGB", (24, 24)).save(path)
            with self.assertRaises(FormatError):
                carrier.load_image(path)
            jpeg = Path(directory) / "cover.jpg"
            Image.new("RGB", (24, 24)).save(jpeg)
            self.assertEqual(carrier.load_image(jpeg).size, (24, 24))
            with self.assertRaises(FormatError):
                carrier.load_image(jpeg, carrier=True)

    def test_signed_integer_tiff_is_not_decoded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "integer.tiff"
            Image.new("I", (32, 32), 1).save(path)
            with self.assertRaises(FormatError):
                carrier.load_image(path)
            with self.assertRaises(FormatError):
                carrier.load_image(path, carrier=True)

    def test_pixel_and_file_limits_before_conversion(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cover.png"
            Image.new("RGB", (32, 32)).save(path)
            with patch.object(carrier, "MAX_PIXELS", 1023), self.assertRaises(CapacityError):
                carrier.load_image(path)
            with patch.object(carrier, "MAX_IMAGE_BYTES", 3), self.assertRaises(CapacityError):
                carrier.load_image(path)

    def test_metadata_removed(self):
        from PIL import PngImagePlugin

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cover.png"
            metadata = PngImagePlugin.PngInfo()
            metadata.add_text("Comment", "not copied")
            Image.new("RGB", (24, 24)).save(path, pnginfo=metadata)
            self.assertEqual(carrier.load_image(path).info, {})
