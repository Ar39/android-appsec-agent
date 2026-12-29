from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SAFE_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,160}$")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class LeaseError(RuntimeError):
    code = "lease_error"


class LeaseBusy(LeaseError):
    code = "device_busy"


class LeaseExpired(LeaseError):
    code = "lease_expired"


class StaleLease(LeaseError):
    code = "stale_lease"


def _safe(value: str, label: str) -> str:
    if not _SAFE_ID.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, path)


class LeaseStore:
    """A host-local, mutex-protected exclusive lease for one Android device."""

    def __init__(self, runs_root: str | Path):
        self.runs_root = Path(runs_root).resolve()
        self.lock_root = self.runs_root / ".locks"
        self.lock_root.mkdir(parents=True, exist_ok=True)

    def _path(self, serial: str) -> Path:
        return self.lock_root / f"{_safe(serial, 'device serial')}.json"

    @contextmanager
    def _mutex(self, serial: str):
        path = self.lock_root / f"{_safe(serial, 'device serial')}.mutex"
        with path.open("a+") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _read(self, serial: str) -> dict[str, Any] | None:
        path = self._path(serial)
        if not path.exists():
            return None
        return json.loads(path.read_text())

    def acquire(
        self,
        *,
        device_serial: str,
        target_package: str,
        run_id: str,
        lease_seconds: int = 120,
    ) -> dict[str, Any]:
        _safe(run_id, "run_id")
        if not 15 <= lease_seconds <= 300:
            raise ValueError("lease_seconds must be between 15 and 300")
        now = time.time()
        with self._mutex(device_serial):
            previous = self._read(device_serial)
            if previous and float(previous["lock_expiry"]) > now:
                raise LeaseBusy(
                    f"device {device_serial} is leased by {previous.get('lock_owner')} "
                    f"until {previous.get('lock_expiry_at')}"
                )
            fencing = int(previous.get("fencing_token", 0)) + 1 if previous else 1
            session_id = f"session_{secrets.token_hex(8)}"
            lease = {
                "device_serial": device_serial,
                "target_package": target_package,
                "session_id": session_id,
                "lock_owner": run_id,
                "lease_token": secrets.token_urlsafe(32),
                "lock_expiry": now + lease_seconds,
                "lock_expiry_at": datetime.fromtimestamp(
                    now + lease_seconds, timezone.utc
                ).isoformat(),
                "fencing_token": fencing,
                "state": "active",
                "created_at": utc_now(),
                "source_tool": "session-trigger",
            }
            _write_json(self._path(device_serial), lease)
            self._write_session(lease)
            return lease

    def _write_session(self, lease: dict[str, Any]) -> None:
        path = (
            self.runs_root
            / _safe(lease["lock_owner"], "run_id")
            / "runtime"
            / "sessions"
            / f"{_safe(lease['session_id'], 'session_id')}.json"
        )
        _write_json(path, lease)

    def validate(self, candidate: dict[str, Any]) -> dict[str, Any]:
        required = (
            "device_serial",
            "session_id",
            "lock_owner",
            "lease_token",
            "fencing_token",
        )
        missing = [name for name in required if candidate.get(name) is None]
        if missing:
            raise StaleLease(f"missing lease fields: {', '.join(missing)}")
        serial = candidate["device_serial"]
        with self._mutex(serial):
            current = self._read(serial)
            if not current:
                raise StaleLease("device lease does not exist")
            for name in required:
                if current.get(name) != candidate.get(name):
                    raise StaleLease(f"lease mismatch: {name}")
            if float(current["lock_expiry"]) <= time.time():
                raise LeaseExpired("device lease has expired")
            return current

    def renew(self, candidate: dict[str, Any], lease_seconds: int = 120) -> dict[str, Any]:
        if not 15 <= lease_seconds <= 300:
            raise ValueError("lease_seconds must be between 15 and 300")
        self.validate(candidate)
        serial = candidate["device_serial"]
        with self._mutex(serial):
            # Revalidate under the acquisition mutex to avoid renewing a replaced lease.
            current = self._read(serial)
            if not current or any(
                current.get(name) != candidate.get(name)
                for name in ("session_id", "lock_owner", "lease_token", "fencing_token")
            ):
                raise StaleLease("lease changed before renewal")
            if float(current["lock_expiry"]) <= time.time():
                raise LeaseExpired("device lease has expired")
            expiry = time.time() + lease_seconds
            current["lock_expiry"] = expiry
            current["lock_expiry_at"] = datetime.fromtimestamp(
                expiry, timezone.utc
            ).isoformat()
            current["renewed_at"] = utc_now()
            _write_json(self._path(serial), current)
            self._write_session(current)
            return current

    def release(self, candidate: dict[str, Any]) -> dict[str, Any]:
        current = self.validate(candidate)
        serial = candidate["device_serial"]
        with self._mutex(serial):
            latest = self._read(serial)
            if not latest or latest.get("lease_token") != candidate.get("lease_token"):
                raise StaleLease("lease changed before release")
            self._path(serial).unlink(missing_ok=True)
            current["state"] = "released"
            current["released_at"] = utc_now()
            self._write_session(current)
            return current
