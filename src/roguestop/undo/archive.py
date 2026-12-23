"""The names inside a zip or tar file, so undo can copy what unpacking it would replace.

The archive may come from anywhere. Only its list of names is read, within a time and size limit,
and nothing is unpacked.
"""

from __future__ import annotations

import os
import stat
import time

MAX_ZIP = 50 * 1024 * 1024      # zipfile reads the whole list at once
MAX_NAMES = 20_000
MAX_READ = 200 * 1024 * 1024    # of a tar, once decompressed


class _Limited:
    """A file that stops being readable when time or size runs out."""

    def __init__(self, raw, deadline: float) -> None:
        self.raw, self.deadline, self.total = raw, deadline, 0

    def read(self, size: int = -1) -> bytes:
        self.total += max(size, 0)
        if self.total > MAX_READ or time.monotonic() > self.deadline:
            raise TimeoutError
        return self.raw.read(size)


def names(path: str, zipped: bool, seconds: float) -> tuple[list[str], bool]:
    """(names of the files inside, was that all of them). Raises OSError if `path` can't be read."""
    import bz2       # loaded only when something is unpacked: every hook call pays for an import
    import gzip
    import lzma
    import tarfile
    import zipfile

    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode):      # reading a pipe would wait for ever
        raise OSError("not a file")
    found: list[str] = []
    deadline = time.monotonic() + seconds
    try:
        if zipped:
            if info.st_size > MAX_ZIP:
                return [], False
            with zipfile.ZipFile(path) as archive:
                every = [i.filename for i in archive.infolist() if not i.is_dir()]
            return every[:MAX_NAMES], len(every) <= MAX_NAMES
        with open(path, "rb") as raw:
            magic = raw.read(6)
            raw.seek(0)
            if magic.startswith(b"\x28\xb5\x2f\xfd"):     # zstd: not in the standard library
                return [], False
            opener = (gzip.GzipFile if magic.startswith(b"\x1f\x8b") else bz2.BZ2File if magic.startswith(b"BZh")
                      else lzma.LZMAFile if magic.startswith(b"\xfd7zXZ") else None)
            stream = opener(filename=raw) if opener in (bz2.BZ2File, lzma.LZMAFile) else opener(fileobj=raw) if opener else raw
            with tarfile.open(fileobj=_Limited(stream, deadline), mode="r|") as archive:
                for member in archive:
                    if not member.isdir():
                        found.append(member.name)
                    if len(found) >= MAX_NAMES or time.monotonic() > deadline:
                        return found, False
    except (TimeoutError, tarfile.TarError, zipfile.BadZipFile, EOFError, lzma.LZMAError, ValueError, NotImplementedError):
        return found, False
    return found, True
