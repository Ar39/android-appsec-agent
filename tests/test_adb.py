import unittest

from android_appsec.adb import normalize_component, process_change, validate_action


class ProcessIdentityTests(unittest.TestCase):
    def test_pid_reuse_is_process_change(self):
        before = {"processes": [{"pid": 42, "boot_id": "a", "start_ticks": 10, "cmdline": "app"}]}
        after = {"processes": [{"pid": 42, "boot_id": "a", "start_ticks": 99, "cmdline": "app"}]}
        change = process_change(before, after)
        self.assertTrue(change["process_changed"])
        self.assertTrue(change["same_pid_reused"])

    def test_activity_switch_with_same_identity_is_not_restart(self):
        snapshot = {"processes": [{"pid": 42, "boot_id": "a", "start_ticks": 10, "cmdline": "app"}]}
        self.assertFalse(process_change(snapshot, snapshot)["process_changed"])

    def test_component_must_stay_in_target_package(self):
        self.assertEqual(
            normalize_component("com.example.app", ".MainActivity"),
            "com.example.app/com.example.app.MainActivity",
        )
        with self.assertRaises(ValueError):
            normalize_component("com.example.app", "com.other.MainActivity")

    def test_intent_action_requires_allowlist(self):
        with self.assertRaises(ValueError):
            validate_action("com.example.action.WEBVIEW", [])


if __name__ == "__main__":
    unittest.main()

class TriggerEvidenceTests(unittest.TestCase):
    def test_only_real_am_success_is_triggered(self):
        from android_appsec.adb import AdbResult
        from android_appsec.cli import trigger_output_succeeded
        self.assertTrue(trigger_output_succeeded(AdbResult(0, "Starting: Intent {}\nStatus: ok\nActivity: com.example/.Main", "")))
        self.assertFalse(trigger_output_succeeded(AdbResult(0, "Status: ok\nError: permission denied", "")))
        self.assertFalse(trigger_output_succeeded(AdbResult(0, "", "")))
        self.assertFalse(trigger_output_succeeded(AdbResult(1, "Status: ok", "")))

class AdbShellSerializationTests(unittest.TestCase):
    def test_intent_extras_preserve_canary_and_shell_metacharacters(self):
        import shlex
        from android_appsec.adb import Adb, AdbResult

        class FakeAdb(Adb):
            def _run(self, args, *, timeout=20, check=True):
                self.args = args
                return AdbResult(0, "", "")

        canary = "https://example.com/android-appsec-canary/nonce?run_id=run_x&probe_id=probe_002&nonce=abc123&quote='"
        adb = FakeAdb()
        adb.start_intent(
            "device", "com.insecureshop", "com.insecureshop.WebView2Activity",
            "com.insecureshop.action.WEBVIEW", ["com.insecureshop.action.WEBVIEW"],
            string_extras={"url": canary},
        )
        command = adb.args[-1]
        self.assertIn("&", command)
        self.assertIn("'", command)
        self.assertEqual(shlex.split(command)[-1], canary)
        self.assertIn("run_id=run_x", shlex.split(command)[-1])
        self.assertIn("probe_id=probe_002", shlex.split(command)[-1])
        self.assertIn("nonce=abc123", shlex.split(command)[-1])
