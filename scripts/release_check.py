"""Build metadata, release checksum verification, and clean installed CLI smoke tests."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import secrets
import subprocess
import tarfile
import tempfile
import venv
import zipfile
from email.parser import BytesParser
from pathlib import Path

PROJECT = "stegacrypt"
ROOT = Path(__file__).resolve().parents[1]


def metadata() -> tuple[str, str]:
    import tomllib

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    version = project["version"]
    if project["name"] != PROJECT or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("unexpected package name or non-release version")
    source = (ROOT / "src" / PROJECT / "__init__.py").read_text(encoding="utf-8")
    if f'__version__ = "{version}"' not in source:
        raise ValueError("package version and pyproject.toml disagree")
    return PROJECT, version


def filenames(version: str) -> tuple[str, str]:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("invalid release version")
    return (f"{PROJECT}-{version}-py3-none-any.whl", f"{PROJECT}-{version}.tar.gz")


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_metadata(path: Path, version: str) -> None:
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            target = f"{PROJECT}-{version}.dist-info/"
            raw = archive.read(target + "METADATA")
            if target + "licenses/LICENSE" not in names:
                raise ValueError("wheel is missing GPL license text")
            if b"Tag: py3-none-any" not in archive.read(target + "WHEEL"):
                raise ValueError("wheel is not the expected universal Python wheel")
    else:
        with tarfile.open(path, "r:gz") as archive:
            target = f"{PROJECT}-{version}/"
            with archive.extractfile(target + "PKG-INFO") as stream:
                raw = stream.read()
            if target + "LICENSE" not in archive.getnames():
                raise ValueError("source distribution is missing GPL license text")
    meta = BytesParser().parsebytes(raw)
    if (meta["Name"], meta["Version"], meta["License-Expression"]) != (
        PROJECT,
        version,
        "GPL-3.0-only",
    ):
        raise ValueError("unexpected name, version or license metadata")


def checksum(directory: Path, version: str) -> None:
    expected = set(filenames(version))
    if {entry.name for entry in directory.iterdir()} != expected:
        raise ValueError("expected exactly one wheel and one source distribution")
    lines = []
    for name in sorted(expected):
        path = directory / name
        verify_metadata(path, version)
        lines.append(f"{digest(path)}  {name}\n")
    (directory / "SHA256SUMS").write_bytes("".join(lines).encode("ascii"))


def verify(directory: Path, version: str) -> list[Path]:
    filenames_expected = set(filenames(version))
    if {entry.name for entry in directory.iterdir()} != filenames_expected | {"SHA256SUMS"}:
        raise ValueError("release file set differs from the expected assets")
    listed: dict[str, str] = {}
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if not match or match[2] in listed:
            raise ValueError("invalid or duplicate checksum entry")
        listed[match[2]] = match[1]
    if set(listed) != filenames_expected:
        raise ValueError("checksum manifest file set differs from assets")
    paths = []
    for name in sorted(listed):
        path = directory / name
        if digest(path) != listed[name]:
            raise ValueError(f"SHA-256 mismatch: {name}")
        verify_metadata(path, version)
        print(f"Verified {name}: {listed[name]}")
        paths.append(path)
    return paths


def run(argv: list[str], workspace: Path, env: dict[str, str]) -> None:
    subprocess.run(argv, cwd=workspace, env=env, check=True)


def verify_install(artifact: Path, version: str) -> None:
    with tempfile.TemporaryDirectory(prefix=f"{PROJECT}-release-") as temp:
        workspace = Path(temp)
        environment = workspace / "venv"
        venv.EnvBuilder(with_pip=True).create(environment)
        bin_dir = environment / ("Scripts" if os.name == "nt" else "bin")
        python = bin_dir / ("python.exe" if os.name == "nt" else "python")
        cli = bin_dir / (PROJECT + (".exe" if os.name == "nt" else ""))
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONHOME", None)
        run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                str(artifact.resolve()),
            ],
            workspace,
            env,
        )
        run([str(python), "-m", "pip", "check"], workspace, env)
        result = subprocess.check_output(
            [str(cli), "--version"], cwd=workspace, env=env, text=True
        ).strip()
        if result != f"{PROJECT} {version}":
            raise RuntimeError(f"unexpected CLI version: {result}")
        payload = b"Release test\x00\xff\n"
        message = workspace / "message.bin"
        message.write_bytes(payload)
        env["STEGACRYPT_RELEASE_TEST_PASS"] = secrets.token_urlsafe(24)
        run(
            [
                str(python),
                "-c",
                "from PIL import Image; Image.new('RGB', (128, 128), (21, 34, 55)).save('cover.png')",
            ],
            workspace,
            env,
        )
        run(
            [
                str(cli),
                "keygen",
                "recipient",
                "--bits",
                "2048",
                "--passphrase-env",
                "STEGACRYPT_RELEASE_TEST_PASS",
            ],
            workspace,
            env,
        )
        run(
            [
                str(cli),
                "hide",
                "-i",
                "cover.png",
                "-k",
                "recipient_public.key",
                "-o",
                "carrier.png",
                "-f",
                "message.bin",
            ],
            workspace,
            env,
        )
        run([str(cli), "inspect", "carrier.png", "--json"], workspace, env)
        run(
            [
                str(cli),
                "reveal",
                "-i",
                "carrier.png",
                "-k",
                "recipient_private.key",
                "-o",
                "restored.bin",
                "--passphrase-env",
                "STEGACRYPT_RELEASE_TEST_PASS",
            ],
            workspace,
            env,
        )
        if (workspace / "restored.bin").read_bytes() != payload:
            raise RuntimeError("recovered bytes do not match")
        print(f"Clean install and installed CLI smoke passed: {artifact.name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("metadata")
    for name in ("checksum", "verify", "smoke"):
        item = sub.add_parser(name)
        item.add_argument("directory", type=Path)
        item.add_argument("version")
    args = parser.parse_args()
    if args.command == "metadata":
        _, version = metadata()
        print(f"version={version}\ntag=v{version}")
    elif args.command == "checksum":
        checksum(args.directory, args.version)
    else:
        artifacts = verify(args.directory, args.version)
        if args.command == "smoke":
            for artifact in artifacts:
                verify_install(artifact, args.version)


if __name__ == "__main__":
    main()
