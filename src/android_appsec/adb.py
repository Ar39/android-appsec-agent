from __future__ import annotations

import re
import shlex
import subprocess
from dataclasses import dataclass
from typing import Iterable

_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_CLASS = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_$]+)+$")
_ACTION = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")


class AdbError(RuntimeError):
    def __init__(self, operation: str, code: int, stdout: str, stderr: str):
        super().__init__(f"{operation} failed ({code}): {stderr or stdout}".strip())
        self.operation = operation
        self.code = code
        self.stdout = stdout
        self.stderr = stderr


@dataclass
class AdbResult:
    code: int
    stdout: str
    stderr: str


def validate_package(package: str) -> str:
    if not _PACKAGE.fullmatch(package):
        raise ValueError("invalid Android package name")
    return package


def normalize_component(package: str, activity: str) -> str:
    validate_package(package)
    if activity.startswith("."):
        activity = package + activity
    if not _CLASS.fullmatch(activity) or not (
        activity == package or activity.startswith(package + ".")
    ):
        raise ValueError("activity must be a class inside the target package")
    return f"{package}/{activity}"


def validate_action(action: str, allowed_actions: Iterable[str]) -> str:
    if not _ACTION.fullmatch(action) or action not in set(allowed_actions):
        raise ValueError("intent action is not in the probe allowlist")
    return action


class Adb:
    def __init__(self, executable: str = "adb"):
        self.executable = executable

    def _run(
        self, args: list[str], *, timeout: float = 20, check: bool = True
    ) -> AdbResult:
        try:
            completed = subprocess.run(
                [self.executable, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise AdbError("adb timeout", 124, error.stdout or "", error.stderr or "") from error
        result = AdbResult(completed.returncode, completed.stdout, completed.stderr)
        if check and result.code != 0:
            raise AdbError(" ".join(args[:3]), result.code, result.stdout, result.stderr)
        return result

    def devices(self) -> list[dict[str, str]]:
        result = self._run(["devices", "-l"])
        devices = []
        for line in result.stdout.splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 2 and fields[1] == "device":
                devices.append({"serial": fields[0], "details": " ".join(fields[2:])})
        return devices

    def _shell(
        self, serial: str, args: list[str], *, timeout: float = 20, check: bool = True
    ) -> AdbResult:
        # adb shell joins arguments into a device-side shell command. Quote
        # every argument so URL query separators and shell metacharacters are
        # data, not device-shell operators (notably '&' and single quotes).
        command = " ".join(shlex.quote(argument) for argument in args)
        return self._run(["-s", serial, "shell", command], timeout=timeout, check=check)

    def installed(self, serial: str, package: str) -> tuple[bool, str]:
        validate_package(package)
        result = self._shell(serial, ["pm", "path", package])
        return bool(result.stdout.strip()), result.stdout.strip()

    def start_activity(self, serial: str, package: str, activity: str) -> AdbResult:
        component = normalize_component(package, activity)
        return self._shell(serial, ["am", "start", "-W", "-n", component], timeout=30)

    def start_deeplink(
        self, serial: str, package: str, uri: str, activity: str | None = None
    ) -> AdbResult:
        args = ["am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", uri]
        if activity:
            args.extend(["-n", normalize_component(package, activity)])
        else:
            args.extend(["-p", validate_package(package)])
        return self._shell(serial, args, timeout=30)

    def start_intent(
        self,
        serial: str,
        package: str,
        activity: str,
        action: str,
        allowed_actions: Iterable[str],
        data_uri: str | None = None,
        string_extras: dict[str, str] | None = None,
    ) -> AdbResult:
        validate_action(action, allowed_actions)
        args = [
            "am",
            "start",
            "-W",
            "-n",
            normalize_component(package, activity),
            "-a",
            action,
        ]
        if data_uri:
            args.extend(["-d", data_uri])
        for key, value in (string_extras or {}).items():
            if key != "url" or not isinstance(value, str) or len(value) > 2048:
                raise ValueError("V1 only permits a bounded string extra named url")
            if any(ord(char) < 32 for char in value):
                raise ValueError("control characters are not allowed in extras")
            args.extend(["--es", key, value])
        return self._shell(serial, args, timeout=30)

    def process_snapshot(self, serial: str, package: str) -> dict:
        validate_package(package)
        pid_result = self._shell(serial, ["pidof", package], check=False)
        if pid_result.code not in (0, 1):
            raise AdbError("pidof", pid_result.code, pid_result.stdout, pid_result.stderr)
        pids = sorted({int(value) for value in pid_result.stdout.split() if value.isdigit()})
        boot = self._shell(
            serial, ["cat", "/proc/sys/kernel/random/boot_id"], check=False
        )
        boot_id = boot.stdout.strip() if boot.code == 0 else ""
        processes = []
        errors = []
        for pid in pids:
            stat = self._shell(serial, ["cat", f"/proc/{pid}/stat"], check=False)
            cmdline = self._shell(serial, ["cat", f"/proc/{pid}/cmdline"], check=False)
            if stat.code != 0 or cmdline.code != 0:
                errors.append(f"PID {pid} disappeared or is unreadable during snapshot")
                continue
            try:
                remainder = stat.stdout.rsplit(") ", 1)[1].split()
                start_ticks = int(remainder[19])
            except (IndexError, ValueError) as error:
                errors.append(f"PID {pid} stat parse failed: {error}")
                continue
            processes.append(
                {
                    "pid": pid,
                    "boot_id": boot_id,
                    "start_ticks": start_ticks,
                    "cmdline": cmdline.stdout.replace("\x00", " ").strip(),
                }
            )
        limitations = [] if boot_id else ["boot_id unavailable; start_ticks and cmdline still checked"]
        limitations.extend(errors)
        return {"processes": processes, "limitations": limitations}


def process_change(before: dict, after: dict) -> dict:
    def identities(snapshot: dict) -> set[tuple]:
        return {
            (
                item["pid"],
                item.get("boot_id", ""),
                item.get("start_ticks"),
                item.get("cmdline", ""),
            )
            for item in snapshot.get("processes", [])
        }

    old = identities(before)
    new = identities(after)
    old_pids = {item[0] for item in old}
    new_pids = {item[0] for item in new}
    return {
        "process_changed": old != new,
        "pid_before": sorted(old_pids),
        "pid_after": sorted(new_pids),
        "same_pid_reused": bool(old_pids & new_pids) and old != new,
        "started": sorted(new - old),
        "exited": sorted(old - new),
    }
