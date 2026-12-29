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
