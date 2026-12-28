"""Dependency-light CLI: binary-safe stdout, diagnostics on stderr."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__, core, envelope, keys
from .errors import CapacityError, StegacryptError
from .storage import protect_inputs, read_bounded, write_bytes


def _password(*, confirm: bool = False) -> bytes:
    if not sys.stdin.isatty():
        raise StegacryptError("a terminal is required for a passphrase or use --passphrase-env")
    first = getpass.getpass("Private key passphrase: ").encode("utf-8")
    if not first:
        raise StegacryptError("passphrase cannot be empty")
    if confirm and getpass.getpass("Repeat passphrase: ").encode("utf-8") != first:
        raise StegacryptError("passphrases do not match")
    return first


def _environment_password(name: str) -> bytes:
    value = os.environ.get(name)
    if not value:
        raise StegacryptError(f"passphrase environment variable is empty or absent: {name}")
    return value.encode("utf-8")


def _report(data: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, ensure_ascii=False, sort_keys=True))
    else:
        for name, value in data.items():
            print(f"{name.replace('_', ' '):>22}  {value}")


def _message(args: argparse.Namespace, limit: int) -> bytes:
    if args.message is not None:
        message = args.message.encode("utf-8")
    elif args.file is not None:
        message = read_bounded(args.file, limit)
    elif not sys.stdin.isatty():
        message = sys.stdin.buffer.read(limit + 1)
    else:
        raise StegacryptError("provide --message, --file, or piped standard input")
    if len(message) > limit:
        raise CapacityError(f"message exceeds the {limit:,}-byte carrier capacity")
    return message


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="stegacrypt",
        description="Authenticated encryption in lossless PNG carriers. Local only.",
    )
    root.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = root.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="create a recipient key pair")
    keygen.add_argument("name")
    keygen.add_argument("--out-dir", type=Path, default=Path("."))
    keygen.add_argument("--bits", type=int, choices=(2048, 3072, 4096), default=3072)
    secret = keygen.add_mutually_exclusive_group()
    secret.add_argument("--no-passphrase", action="store_true")
    secret.add_argument("--passphrase-env", metavar="NAME")

    hide = sub.add_parser("hide", aliases=["encrypt"], help="encrypt and embed a message")
    hide.add_argument("-i", "--image", required=True, type=Path)
    hide.add_argument("-k", "--key", required=True, type=Path)
    hide.add_argument("-o", "--output", required=True, type=Path)
    inp = hide.add_mutually_exclusive_group()
    inp.add_argument("-m", "--message")
    inp.add_argument("-f", "--file", type=Path)
    hide.add_argument("--force", action="store_true")
    hide.add_argument("--json", action="store_true")

    reveal = sub.add_parser(
        "reveal", aliases=["decrypt"], help="authenticate and extract a message"
    )
    reveal.add_argument("-i", "--image", required=True, type=Path)
    reveal.add_argument("-k", "--key", required=True, type=Path)
    reveal.add_argument("-o", "--output", type=Path)
    reveal.add_argument("--force", action="store_true")
    reveal.add_argument("--passphrase-env", metavar="NAME")

    cap = sub.add_parser("capacity", help="measure maximum message size")
    cap.add_argument("image", type=Path)
    cap.add_argument("-k", "--key", type=Path, help="recipient public key; default RSA-3072")
    cap.add_argument("--json", action="store_true")

    inspect = sub.add_parser("inspect", help="read UNAUTHENTICATED envelope metadata")
    inspect.add_argument("image", type=Path)
    inspect.add_argument("--json", action="store_true")

    identity = sub.add_parser("fingerprint", help="display public key SHA-256 identity")
    identity.add_argument("key", type=Path)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "keygen":
            password = (
                None
                if args.no_passphrase
                else _environment_password(args.passphrase_env)
                if args.passphrase_env
                else _password(confirm=True)
            )
            private, public = keys.generate_keypair(
                args.name, args.out_dir, bits=args.bits, passphrase=password
            )
            _report(
                {
                    "public key": str(public),
                    "private key": str(private),
                    "fingerprint": keys.fingerprint(keys.load_public_key(public)).hex(),
                },
                False,
            )
        elif args.command in ("hide", "encrypt"):
            if args.file is not None:
                protect_inputs(args.output, (args.file,))
            measured = core.measure(args.image, args.key)
            if not measured.can_encode:
                raise CapacityError("carrier cannot contain even the envelope overhead")
            message = _message(args, measured.message_bytes)
            size = core.hide(args.image, args.key, message, args.output, force=args.force)
            _report(
                {
                    "output": str(args.output),
                    "message_bytes": len(message),
                    "envelope_bytes": size,
                    "format_version": envelope.VERSION,
                },
                args.json,
            )
        elif args.command in ("reveal", "decrypt"):
            if args.force and args.output is None:
                raise StegacryptError("--force requires an output file")
            password = (
                _environment_password(args.passphrase_env)
                if args.passphrase_env
                else _password()
                if keys.is_encrypted(args.key)
                else None
            )
            message = core.reveal(args.image, args.key, password)
            if args.output:
                protect_inputs(args.output, (args.image, args.key))
                write_bytes(args.output, message, force=args.force)
            else:
                sys.stdout.buffer.write(message)
        elif args.command == "capacity":
            value = core.measure(args.image, args.key)
            _report({**asdict(value), "can_encode": value.can_encode}, args.json)
        elif args.command == "inspect":
            _report(asdict(core.inspect_carrier(args.image)), args.json)
        elif args.command == "fingerprint":
            print(keys.fingerprint(keys.load_public_key(args.key)).hex())
        return 0
    except (StegacryptError, OSError, ValueError) as exc:
        print(f"stegacrypt: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nstegacrypt: interrupted", file=sys.stderr)
        return 130
