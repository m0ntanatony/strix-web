"""Read each file the engine writes once per change.

The web UI polls a scan's ``run.json``, ``vulnerabilities.json``, report and
log every second or two, from every open tab. The engine rewrites those files
far less often than that, so every read here is keyed on the files' size and
modification time: an unchanged file is never read or parsed again.

Only the engine's own readers are used to build values (they are passed in as
``build``), so nothing here has to follow the engine's file formats.
"""

from __future__ import annotations

import gzip
import hashlib
import threading
from collections import OrderedDict
from typing import TYPE_CHECKING, Any, TypeVar


if TYPE_CHECKING:
    from collections.abc import Callable, Hashable, Sequence
    from pathlib import Path

T = TypeVar("T")

Signature = tuple[tuple[int, int], ...]


def signature(paths: Sequence[Path]) -> Signature:
    """``(mtime_ns, size)`` per path; ``(-1, -1)`` for one that does not exist."""
    out = []
    for path in paths:
        try:
            st = path.stat()
        except OSError:
            out.append((-1, -1))
        else:
            out.append((st.st_mtime_ns, st.st_size))
    return tuple(out)


class FileCache:
    """Values built from files, rebuilt only when one of the files changes.

    Callers must treat returned values as read-only: they are shared between
    requests.
    """

    def __init__(self, max_entries: int = 512) -> None:
        self._max = max_entries
        self._lock = threading.Lock()
        self._entries: OrderedDict[Hashable, tuple[Signature, Any]] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, key: Hashable, paths: Sequence[Path], build: Callable[[], T]) -> T:
        sig = signature(paths)
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry[0] == sig:
                self._entries.move_to_end(key)
                self.hits += 1
                return entry[1]  # type: ignore[no-any-return]
        # Built outside the lock: a slow read must not hold up other runs.
        value = build()
        with self._lock:
            self.misses += 1
            self._entries[key] = (sig, value)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)
        return value

    def forget(self, key: Hashable) -> None:
        with self._lock:
            self._entries.pop(key, None)


__all__ = ["FileCache", "signature"]


class Encoded:
    """A response body's ETag, and its gzip form once asked for."""

    def __init__(self, body: bytes) -> None:
        self.body = body
        self.etag = '"' + hashlib.blake2b(body, digest_size=12).hexdigest() + '"'
        self._gzipped: bytes | None = None

    def gzipped(self) -> bytes:
        if self._gzipped is None:
            self._gzipped = gzip.compress(self.body, compresslevel=5)
        return self._gzipped


class EncodedCache:
    """Encodings of large bodies that are sent again as the same object.

    A transcript that did not change is the same ``bytes`` object every time
    (TranscriptCache keeps it), so its hash and gzip form are computed once
    instead of on each poll. Smaller bodies are cheap and not kept.
    """

    def __init__(self, min_bytes: int = 256 * 1024, max_entries: int = 8) -> None:
        self._min = min_bytes
        self._max = max_entries
        self._lock = threading.Lock()
        self._entries: OrderedDict[int, Encoded] = OrderedDict()

    def get(self, body: bytes) -> Encoded:
        if len(body) < self._min:
            return Encoded(body)
        with self._lock:
            hit = self._entries.get(id(body))
            # The entry holds the body, so its id cannot be reused while cached.
            if hit is not None and hit.body is body:
                self._entries.move_to_end(id(body))
                return hit
        encoded = Encoded(body)
        with self._lock:
            self._entries[id(body)] = encoded
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)
        return encoded
