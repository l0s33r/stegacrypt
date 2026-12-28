"""Reproducible local benchmark; reports measured results, never claims a baseline."""

from __future__ import annotations

import argparse
import json
import random
import statistics
import tempfile
from pathlib import Path
from time import perf_counter

from PIL import Image

from stegacrypt import hide, measure, reveal
from stegacrypt.keys import generate_keypair


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size", default="1920x1080")
    parser.add_argument("--bytes", type=int, default=65536)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    width, height = map(int, args.size.lower().split("x"))
    if min(width, height, args.runs) <= 0 or width * height > 12_000_000 or args.bytes < 0:
        parser.error("invalid dimensions, run count or payload size")
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        cover = base / "cover.png"
        Image.new("RGB", (width, height), (44, 48, 55)).save(cover)
        private, public = generate_keypair("benchmark", base, bits=2048)
        if args.bytes > measure(cover, public).message_bytes:
            parser.error("payload exceeds carrier capacity")
        payload = random.Random(42).randbytes(args.bytes)
        encode, decode = [], []
        for i in range(args.runs):
            output = base / f"carrier-{i}.png"
            start = perf_counter()
            hide(cover, public, payload, output)
            encode.append(perf_counter() - start)
            start = perf_counter()
            assert reveal(output, private) == payload
            decode.append(perf_counter() - start)
        print(
            json.dumps(
                {
                    "image": args.size,
                    "bytes": args.bytes,
                    "runs": args.runs,
                    "hide_median_seconds": statistics.median(encode),
                    "reveal_median_seconds": statistics.median(decode),
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
