"""Bounded file reads and same-directory atomic output publication."""

from __future__ import annotations

import os
import stat
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import BinaryIO

from .errors import CapacityError, OutputError


def read_bounded(path: Path, limit: int) -> bytes:
    """Reject non-regular files and never read more than limit + 1 bytes."""
    if not stat.S_ISREG(path.stat().st_mode):
        raise OutputError(f"not a regular file: {path}")
    # O_NONBLOCK prevents a race from turning a file read into a FIFO wait.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OutputError(f"not a regular file: {path}")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise CapacityError(f"{path} exceeds the {limit:,}-byte limit")
    return data


def protect_inputs(destination: Path, inputs: Iterable[Path]) -> None:
    """Never replace an input, even through a hard link or symlink alias."""
    for source in inputs:
        try:
            if destination.resolve() == source.resolve() or (
                destination.exists() and source.exists() and destination.samefile(source)
            ):
                raise OutputError(f"output aliases an input: {source}")
        except OSError as exc:
            raise OutputError(f"cannot compare input and output: {exc}") from exc


def atomic_write(
    destination: Path,
    write: Callable[[BinaryIO], object],
    *,
    force: bool = False,
    mode: int = 0o600,
) -> None:
    """Write, flush, and atomically publish; fail closed if no-clobber is unsupported.

    The default hard-link publication is atomic and cannot replace an existing
    destination. A filesystem without hard-link support fails without changing
    the existing data. Explicit --force uses same-directory os.replace instead.
    """
    destination = Path(destination)
    if destination.is_symlink():
        raise OutputError(f"refusing symbolic link output: {destination}")
    temporary: Path | None = None
    try:
        fd, name = tempfile.mkstemp(
            prefix=f".{destination.name}.", suffix=".part", dir=destination.parent
        )
        temporary = Path(name)
        with os.fdopen(fd, "wb") as stream:
            if hasattr(os, "fchmod"):
                os.fchmod(stream.fileno(), mode)
            write(stream)
            stream.flush()
            os.fsync(stream.fileno())
        if force:
            os.replace(temporary, destination)
        else:
            # link() fails on an existing path, including a symlink created
            # between the initial check and publication.
            os.link(temporary, destination)
    except FileExistsError as exc:
        raise OutputError(
            f"output already exists: {destination}; use --force if supported"
        ) from exc
    except OSError as exc:
        raise OutputError(f"cannot publish {destination}: {exc}") from exc
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_bytes(destination: Path, data: bytes, *, force: bool = False, mode: int = 0o600) -> None:
    atomic_write(destination, lambda stream: stream.write(data), force=force, mode=mode)
