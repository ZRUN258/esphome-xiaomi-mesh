"""Fail-closed atomic SEQ/IV journal storage for Home Assistant Xiaomi Mesh entries."""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Any

from homeassistant.core import HomeAssistant

_MAX_SEQ_JOURNAL_BYTES = 4096


class SeqJournalCorruptError(OSError):
    """Raised when the persistent SEQ/IV journal exists on disk but is corrupt or unreadable."""


def _fsync_parent_dir(parent: Path) -> None:
    """Flush directory entry metadata after atomic rename when supported."""
    flags = getattr(os, "O_RDONLY", 0) | getattr(os, "O_CLOEXEC", 0)
    fd: int | None = None
    try:
        fd = os.open(parent, flags)
        os.fsync(fd)
    except OSError:
        return
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def _read_seq_journal_sync(path: Path) -> dict[str, Any] | None:
    """Strictly read and validate `.seq.json`; return None only when absent, else raise SeqJournalCorruptError."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SeqJournalCorruptError(f"Unable to open SEQ journal {path.name}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _MAX_SEQ_JOURNAL_BYTES:
            raise SeqJournalCorruptError(f"Invalid SEQ journal file metadata for {path.name}")
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_SEQ_JOURNAL_BYTES:
            chunk = os.read(fd, (_MAX_SEQ_JOURNAL_BYTES + 1) - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > _MAX_SEQ_JOURNAL_BYTES:
            raise SeqJournalCorruptError(f"SEQ journal {path.name} exceeds max size")
        raw = b"".join(chunks)
    except OSError as exc:
        if isinstance(exc, SeqJournalCorruptError):
            raise
        raise SeqJournalCorruptError(f"Failed reading SEQ journal {path.name}: {exc}") from exc
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SeqJournalCorruptError(f"Corrupt JSON in SEQ journal {path.name}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise SeqJournalCorruptError(f"SEQ journal {path.name} must contain a JSON object")

    raw_seq = parsed.get("seq")
    raw_iv = parsed.get("iv_index")
    if (
        not isinstance(raw_seq, int)
        or isinstance(raw_seq, bool)
        or not isinstance(raw_iv, int)
        or isinstance(raw_iv, bool)
        or not (1 <= raw_seq <= 0xFFFFFF)
        or not (0 <= raw_iv <= 0xFFFFFFFF)
    ):
        raise SeqJournalCorruptError(f"Invalid seq/iv_index values in SEQ journal {path.name}")

    raw_scope = parsed.get("scope")
    if raw_scope is not None and not isinstance(raw_scope, str):
        raise SeqJournalCorruptError(f"Invalid scope type in SEQ journal {path.name}")

    out: dict[str, Any] = {"seq": int(raw_seq), "iv_index": int(raw_iv)}
    if isinstance(raw_scope, str) and raw_scope:
        out["scope"] = raw_scope
    return out


def _write_seq_journal_sync(
    path: Path,
    raw: bytes,
    fsync: bool = True,
    skip_if_exists: bool = False,
) -> None:
    """Atomically persist SEQ journal bytes with explicit OSError propagation on failure."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None and stat.S_ISLNK(st.st_mode):
        raise OSError(f"Refusing to write symlink SEQ journal: {path.name}")
    if skip_if_exists and path.exists():
        return

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}-", suffix=".tmp", dir=str(path.parent))
    fd_open = True
    try:
        with contextlib.suppress(OSError, AttributeError):
            os.fchmod(fd, 0o600)
        mv = memoryview(raw)
        try:
            written = 0
            total = len(raw)
            while written < total:
                n = os.write(fd, mv[written:])
                if n <= 0:
                    raise OSError(f"Short write on {tmp_name}")
                written += n
        finally:
            mv.release()
        if fsync:
            os.fsync(fd)
        fd_open = False
        os.close(fd)
        os.replace(tmp_name, path)
    except BaseException:
        if fd_open:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise

    if fsync:
        _fsync_parent_dir(path.parent)


def _remove_seq_journal_sync(path: Path) -> None:
    """Best-effort removal of `.seq.json` during config entry deletion."""
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


class MeshSeqJournal:
    """Explicit-error executor-backed SEQ/IV journal independent of HA Store._async_write_data."""

    def __init__(self, hass: HomeAssistant, store_key: str) -> None:
        self.hass = hass
        self.store_key = store_key
        cfg_path = getattr(getattr(hass, "config", None), "path", None)
        self.path: Path | None = (
            Path(str(cfg_path(".storage", f"{store_key}.seq.json")))
            if callable(cfg_path)
            else None
        )
        self._last_confirmed: tuple[str, int, int] | None = None
        self._last_fsynced: bool = False
        self._last_raw: bytes | None = None
        self.corrupt: bool = False

    async def async_load(self) -> dict[str, Any] | None:
        """Load validated SEQ/IV state via executor, raising SeqJournalCorruptError on corruption."""
        if self.path is None:
            return None
        try:
            loaded = await self.hass.async_add_executor_job(_read_seq_journal_sync, self.path)
        except SeqJournalCorruptError:
            self.corrupt = True
            raise
        self.corrupt = False
        return loaded

    async def async_save(self, *, seq: int, iv_index: int, scope: str, fsync: bool = True) -> bool:
        """Persist critical SEQ/IV via executor and confirm success before updating watermarks."""
        if self.corrupt:
            raise SeqJournalCorruptError("Refusing to overwrite corrupt SEQ journal without explicit recovery")
        if self.path is None:
            return False
        s_val = max(1, min(0xFFFFFF, int(seq)))
        iv_val = max(0, min(0xFFFFFFFF, int(iv_index)))
        payload = {"version": 1, "scope": scope, "seq": s_val, "iv_index": iv_val}
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        key = (scope, s_val, iv_val)
        skip_if_exists = (
            not self.corrupt
            and self._last_confirmed == key
            and (not fsync or self._last_fsynced)
            and self._last_raw == raw
        )
        await self.hass.async_add_executor_job(
            _write_seq_journal_sync, self.path, raw, fsync, skip_if_exists
        )
        self.corrupt = False
        self._last_confirmed = key
        self._last_fsynced = bool(fsync)
        self._last_raw = raw
        return True

    async def async_remove(self) -> None:
        """Delete the independent SEQ/IV journal when the config entry is removed."""
        if self.path is None:
            return
        await self.hass.async_add_executor_job(_remove_seq_journal_sync, self.path)
        self._last_confirmed = None
        self._last_fsynced = False
        self._last_raw = None
        self.corrupt = False
