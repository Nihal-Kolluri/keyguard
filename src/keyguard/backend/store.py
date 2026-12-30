"""Persistent local storage for dismissed findings and fix checklist progress."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DISMISSALS_FILENAME = ".keyguard-dismissals.json"


def compute_finding_id(
    *,
    commit: str | None,
    file: str,
    line: int,
    rule_id: str,
    masked_value: str,
) -> str:
    """Compute a stable, secret-free identifier for a finding."""
    raw = f"{commit or ''}|{file}|{line}|{rule_id}|{masked_value}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def resolve_store_path(target: Path) -> Path:
    """Return the path to `.keyguard-dismissals.json` for a scanned target."""
    resolved = target.resolve()
    base = resolved.parent if resolved.is_file() else resolved
    return base / DISMISSALS_FILENAME


class DismissalStore:
    """Thread-safe JSON store for dismissed findings and checklist state."""

    def __init__(self, store_path: Path) -> None:
        self.store_path = store_path
        self._lock = threading.Lock()

    @classmethod
    def for_target(cls, target: Path) -> DismissalStore:
        return cls(resolve_store_path(target))

    def _read_unlocked(self) -> dict[str, Any]:
        if not self.store_path.is_file():
            return {"version": 1, "dismissed": {}, "steps": {}}
        try:
            data = json.loads(self.store_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"version": 1, "dismissed": {}, "steps": {}}
        if not isinstance(data, dict):
            return {"version": 1, "dismissed": {}, "steps": {}}
        dismissed = data.get("dismissed")
        steps = data.get("steps")
        return {
            "version": 1,
            "dismissed": dict(dismissed) if isinstance(dismissed, dict) else {},
            "steps": dict(steps) if isinstance(steps, dict) else {},
        }

    def _write_unlocked(self, data: dict[str, Any]) -> None:
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.store_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        tmp_path.replace(self.store_path)

    def dismissed_ids(self) -> set[str]:
        with self._lock:
            data = self._read_unlocked()
            return set(data["dismissed"].keys())

    def snapshot(self) -> tuple[set[str], dict[str, list[int]]]:
        with self._lock:
            data = self._read_unlocked()
            steps: dict[str, list[int]] = {}
            for fid, vals in data["steps"].items():
                if isinstance(vals, list):
                    steps[str(fid)] = sorted({int(v) for v in vals if isinstance(v, int)})
            return set(data["dismissed"].keys()), steps

    def set_dismissed(
        self,
        finding_id: str,
        dismissed: bool,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        with self._lock:
            data = self._read_unlocked()
            if dismissed:
                entry = {
                    "file": str((metadata or {}).get("file", "")),
                    "line": int((metadata or {}).get("line", 0)),
                    "commit": (metadata or {}).get("commit"),
                    "rule_id": str((metadata or {}).get("rule_id", "")),
                    "type": str((metadata or {}).get("type", "")),
                    "masked_value": str((metadata or {}).get("masked_value", "")),
                    "dismissed_at": datetime.now(timezone.utc).isoformat(),
                }
                data["dismissed"][finding_id] = entry
            else:
                data["dismissed"].pop(finding_id, None)
            self._write_unlocked(data)
            return dismissed

    def set_step(self, finding_id: str, step_index: int, done: bool) -> list[int]:
        if step_index < 0:
            raise ValueError("step_index must be non-negative")
        with self._lock:
            data = self._read_unlocked()
            existing = data["steps"].get(finding_id, [])
            current = {int(v) for v in existing if isinstance(v, int)}
            if done:
                current.add(step_index)
            else:
                current.discard(step_index)
            updated = sorted(current)
            if updated:
                data["steps"][finding_id] = updated
            else:
                data["steps"].pop(finding_id, None)
            self._write_unlocked(data)
            return updated
