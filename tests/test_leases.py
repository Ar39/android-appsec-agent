import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from android_appsec.leases import LeaseBusy, LeaseExpired, LeaseStore, StaleLease


class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = LeaseStore(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def acquire(self, run_id="run_1"):
        return self.store.acquire(
            device_serial="device-1",
            target_package="com.example.app",
            run_id=run_id,
            lease_seconds=30,
        )

    def test_exclusive_device_and_fencing_after_expiry(self):
        first = self.acquire()
        with self.assertRaises(LeaseBusy):
            self.acquire("run_2")
        first["lock_expiry"] = 1
        path = Path(self.temp.name) / ".locks" / "device-1.json"
        path.write_text(json.dumps(first))
        second = self.acquire("run_2")
        self.assertEqual(second["fencing_token"], first["fencing_token"] + 1)
        with self.assertRaises(StaleLease):
            self.store.validate(first)
        self.assertEqual(self.store.validate(second)["session_id"], second["session_id"])

    def test_expired_lease_is_rejected(self):
        lease = self.acquire()
        lease["lock_expiry"] = 1
        path = Path(self.temp.name) / ".locks" / "device-1.json"
        path.write_text(json.dumps(lease))
        with self.assertRaises(LeaseExpired):
            self.store.validate(lease)

    def test_release_removes_only_current_lease(self):
        lease = self.acquire()
        released = self.store.release(lease)
        self.assertEqual(released["state"], "released")
        with self.assertRaises(StaleLease):
            self.store.validate(lease)

    @patch("android_appsec.leases.time.time", return_value=1000)
    def test_session_artifact_is_traceable(self, _time):
        lease = self.acquire()
        artifact = (
            Path(self.temp.name)
            / "run_1/runtime/sessions"
            / f"{lease['session_id']}.json"
        )
        self.assertTrue(artifact.exists())
        self.assertEqual(json.loads(artifact.read_text())["lock_owner"], "run_1")


if __name__ == "__main__":
    unittest.main()

class CliAcquireRegressionTests(unittest.TestCase):
    def test_acquire_does_not_require_lease_arguments(self):
        from android_appsec.cli import build_parser, execute
        with tempfile.TemporaryDirectory() as root:
            args = build_parser().parse_args([
                "acquire", "--runs-root", root, "--run-id", "run_cli",
                "--device-serial", "device-1", "--package", "com.example.app",
            ])
            result = execute(args)
            self.assertEqual(result["status"], "success")
            self.assertEqual(result["session"]["lock_owner"], "run_cli")
