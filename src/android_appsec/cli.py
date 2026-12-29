from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from android_appsec.adb import Adb, AdbError, normalize_component, process_change  # noqa: E402
from android_appsec.leases import (  # noqa: E402
    LeaseError,
    LeaseStore,
    utc_now,
)


def trigger_output_succeeded(result) -> bool:
    """Only a real, successful am start result counts as a component trigger."""
    output = f"{result.stdout}\n{result.stderr}"
    return result.code == 0 and "Status: ok" in result.stdout and "Error" not in output and "Exception" not in output


def _json_output(value: dict) -> None:
    print(json.dumps(value, ensure_ascii=False, sort_keys=True))


def _lease_from_args(args: argparse.Namespace) -> dict:
    return {
        "device_serial": args.device_serial,
        "session_id": args.session_id,
        "lock_owner": args.run_id,
        "lease_token": args.lease_token,
        "fencing_token": args.fencing_token,
    }


def _add_lease_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--runs-root", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--device-serial", required=True)
    parser.add_argument("--session-id", required=True)
    parser.add_argument("--lease-token", required=True)
    parser.add_argument("--fencing-token", required=True, type=int)


def _validated_uri(uri: str, allowed_schemes: list[str]) -> str:
    if not uri or len(uri) > 4096 or any(ord(char) < 32 for char in uri):
        raise ValueError("URI is empty, too long, or contains control characters")
    parsed = urlsplit(uri)
    if parsed.scheme not in set(allowed_schemes):
        raise ValueError("URI scheme is not in the probe allowlist")
    if parsed.scheme in ("http", "https") and not parsed.hostname:
        raise ValueError("HTTP(S) URI requires a host")
    return uri


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="session-trigger")
    parser.add_argument("--adb", default="adb")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("discover")
    check = commands.add_parser("check-target")
    check.add_argument("--device-serial", required=True)
    check.add_argument("--package", required=True)

    acquire = commands.add_parser("acquire")
    acquire.add_argument("--runs-root", required=True)
    acquire.add_argument("--run-id", required=True)
    acquire.add_argument("--device-serial", required=True)
    acquire.add_argument("--package", required=True)
    acquire.add_argument("--lease-seconds", type=int, default=120)

    for name in ("snapshot", "release", "renew", "trigger", "compare-processes"):
        sub = commands.add_parser(name)
        _add_lease_arguments(sub)
        if name == "snapshot":
            sub.add_argument("--package", required=True)
        if name == "renew":
            sub.add_argument("--lease-seconds", type=int, default=120)
        if name == "trigger":
            sub.add_argument("--package", required=True)
            sub.add_argument("--spec-json", required=True)
        if name == "compare-processes":
            sub.add_argument("--before-json", required=True)
            sub.add_argument("--after-json", required=True)
    return parser


def execute(args: argparse.Namespace) -> dict:
    adb = Adb(args.adb)
    if args.command == "discover":
        devices = adb.devices()
        return {"status": "success", "devices": devices}
    if args.command == "check-target":
        installed, paths = adb.installed(args.device_serial, args.package)
        return {
            "status": "success",
            "device_serial": args.device_serial,
            "package": args.package,
            "installed": installed,
            "package_paths": paths.splitlines(),
        }

    store = LeaseStore(args.runs_root)
    if args.command == "acquire":
        lease = store.acquire(
            device_serial=args.device_serial,
            target_package=args.package,
            run_id=args.run_id,
            lease_seconds=args.lease_seconds,
        )
        return {"status": "success", "session": lease}
    candidate = _lease_from_args(args)
    if args.command == "release":
        return {"status": "success", "session": store.release(candidate)}
    if args.command == "renew":
        return {
            "status": "success",
            "session": store.renew(candidate, args.lease_seconds),
        }

    # Every state-changing or process-observing S3 operation validates its lease
    # immediately before touching ADB. A second check detects replacement/expiry
    # while the operation was in flight.
    store.validate(candidate)
    if args.command == "snapshot":
        result = adb.process_snapshot(args.device_serial, args.package)
        store.validate(candidate)
        return {"status": "success", "session_id": args.session_id, **result}
    if args.command == "compare-processes":
        before = json.loads(args.before_json)
        after = json.loads(args.after_json)
        store.validate(candidate)
        return {
            "status": "success",
            "session_id": args.session_id,
            **process_change(before, after),
        }
    if args.command == "trigger":
        spec = json.loads(args.spec_json)
        kind = spec.get("type")
        if kind == "activity":
            result = adb.start_activity(
                args.device_serial, args.package, spec.get("activity", "")
            )
        elif kind == "deeplink":
            uri = _validated_uri(
                spec.get("value", ""), spec.get("allowed_schemes", ["http", "https"])
            )
            result = adb.start_deeplink(
                args.device_serial, args.package, uri, spec.get("activity")
            )
        elif kind == "intent":
            data_uri = spec.get("data_uri")
            if data_uri:
                data_uri = _validated_uri(
                    data_uri, spec.get("allowed_schemes", ["http", "https"])
                )
            result = adb.start_intent(
                args.device_serial,
                args.package,
                spec.get("activity", ""),
                spec.get("action", ""),
                spec.get("allowed_actions", []),
                data_uri,
                spec.get("string_extras", {}),
            )
        else:
            raise ValueError("trigger type must be activity, deeplink, or intent")
        store.validate(candidate)
        if not trigger_output_succeeded(result):
            raise AdbError("trigger", result.code or 1, result.stdout, result.stderr)
        component = normalize_component(args.package, spec["activity"]) if spec.get("activity") else args.package
        return {
            "status": "success",
            "session_id": args.session_id,
            "component": component,
            "test_triggerable": True,
            "triggered": True,
            "trigger_status": "success",
            "trigger_evidence": {"stdout": result.stdout, "stderr": result.stderr},
            "adb_exit_code": result.code,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
    raise ValueError(f"unsupported command {args.command}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = execute(args)
        result.setdefault("created_at", utc_now())
        result.setdefault("source_tool", "session-trigger")
        _json_output(result)
        return 0
    except LeaseError as error:
        _json_output({"status": "blocked", "error_code": error.code, "error": str(error)})
        return 4
    except (AdbError, ValueError, KeyError, json.JSONDecodeError) as error:
        code = getattr(error, "code", "invalid_request")
        payload = {"status": "failed", "error_code": code, "error": str(error), "triggered": False, "test_triggerable": False}
        if args.command == "trigger":
            try:
                spec = json.loads(args.spec_json)
                payload["component"] = spec.get("activity")
                payload["trigger_evidence"] = {"stdout": getattr(error, "stdout", ""), "stderr": getattr(error, "stderr", "")}
            except Exception:
                payload["trigger_evidence"] = {"parse_error": "invalid trigger specification"}
        _json_output(payload)
        return 3
    except Exception as error:
        _json_output({"status": "failed", "error_code": "internal_error", "error": f"{type(error).__name__}: {error}"})
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
