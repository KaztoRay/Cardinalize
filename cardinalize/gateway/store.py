"""Secure, process-safe storage for subscription OAuth token records.

Tokens are long-lived credentials, so the file is created 0600 (owner-only) and
written atomically. A cross-process file lock serializes refreshes so two engine
runs can't both spend a single-use refresh token (mirrors strix's codex guard).
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any


class TokenStore:
    """A keyed JSON file of OAuth records (``{provider: record}``)."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()           # protects individual read/write ops
        self._refresh_lock = threading.Lock()   # serializes refreshes in-process

    @property
    def path(self) -> Path:
        return self._path

    def _read_all(self) -> dict[str, Any]:
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write_all(self, data: dict[str, Any]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # Atomic replace with owner-only perms so the token never exists world-readable.
        fd, tmp = tempfile.mkstemp(dir=str(self._path.parent), prefix=".tok-", suffix=".json")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            os.replace(tmp, self._path)
            with contextlib.suppress(OSError):
                os.chmod(self._path, 0o600)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def get(self, provider: str) -> dict[str, Any] | None:
        with self._lock:
            record = self._read_all().get(provider)
        return record if isinstance(record, dict) else None

    def put(self, provider: str, record: dict[str, Any]) -> None:
        with self._lock:
            data = self._read_all()
            data[provider] = record
            self._write_all(data)

    def delete(self, provider: str) -> None:
        with self._lock:
            data = self._read_all()
            if provider not in data:
                return
            del data[provider]
            if data:
                self._write_all(data)
            else:
                with contextlib.suppress(OSError):
                    self._path.unlink()

    @contextlib.contextmanager
    def refresh_guard(self, provider: str) -> Iterator[None]:
        """Serialize refresh within and across processes for one provider.

        Holds a dedicated refresh lock (not the read/write lock), so get()/put()
        called inside the guard don't deadlock.
        """
        with self._refresh_lock:
            try:
                import fcntl

                lock_path = self._path.with_suffix(f".{provider}.lock")
                lock_path.parent.mkdir(parents=True, exist_ok=True)
                handle = lock_path.open("w")
            except (ImportError, OSError):
                yield
                return
            try:
                with contextlib.suppress(OSError):
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                yield
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                handle.close()
