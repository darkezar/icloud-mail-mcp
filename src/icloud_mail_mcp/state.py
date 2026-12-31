"""Небольшое хранилище состояния в одном JSON-файле каталога службы.

Хранит выданные токены (только их SHA-256, не сами токены), отметки «до какого письма уже
показано» по папкам и счётчик неудачных входов. Запись атомарная: временный файл и rename.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

T = TypeVar("T")

_EMPTY: dict[str, Any] = {
    "version": 1,
    "access": {},
    "refresh": {},
    "used_refresh": {},
    "checkpoints": {},
    "login_failures": [],
}


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class StateStore:
    def __init__(self, directory: Path) -> None:
        self._path = directory / "state.json"
        self._lock = threading.Lock()
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._data = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return json.loads(json.dumps(_EMPTY))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"файл состояния повреждён: {self._path}") from exc
        data = json.loads(json.dumps(_EMPTY))
        data.update({k: v for k, v in raw.items() if k in data})
        return data

    def _save(self) -> None:
        now = time.time()
        for section in ("access", "refresh", "used_refresh"):
            self._data[section] = {
                k: v for k, v in self._data[section].items() if (v.get("expires_at") or now + 1) > now
            }
        self._data["login_failures"] = [t for t in self._data["login_failures"] if t > now - 24 * 3600]
        fd, tmp = tempfile.mkstemp(dir=self._path.parent, prefix=".state.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._data, fh, ensure_ascii=False, separators=(",", ":"))
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self._path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def read(self, fn: Callable[[dict[str, Any]], T]) -> T:
        with self._lock:
            return fn(self._data)

    def update(self, fn: Callable[[dict[str, Any]], T]) -> T:
        """Изменить состояние под блокировкой и сразу сохранить на диск."""
        with self._lock:
            result = fn(self._data)
            self._save()
            return result

    def revoke_all_tokens(self) -> int:
        def drop(data: dict[str, Any]) -> int:
            count = len(data["access"]) + len(data["refresh"])
            data["access"].clear()
            data["refresh"].clear()
            data["used_refresh"].clear()
            return count

        return self.update(drop)
