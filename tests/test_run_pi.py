import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest


class RunPiCredentialCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.home = root / "home"
        self.agent = root / "agent"
        self.bin = root / "bin"
        (self.home / ".pi" / "agent").mkdir(parents=True)
        self.agent.mkdir()
        self.bin.mkdir()
        for name in ("models.json", "auth.json", "settings.json"):
            (self.home / ".pi" / "agent" / name).write_text(f"fixture-{name}")
        # Pre-existing files in the configured parent must never be overwritten
        # or deleted, including files with the same names as Pi configuration.
        for name in ("models.json", "auth.json", "settings.json"):
            (self.agent / name).write_text(f"preexisting-{name}")
        child_script = (
            "#!/bin/sh\n"
            "AGENT=\"$2\"\n"
            "if [ \"$(basename \"$0\")\" = \"node\" ]; then for d in \"$PI_APPSEC_AGENT_DIR\"/run.*; do AGENT=\"$d\"; done; fi\n"
            "test -f \"$AGENT/settings.json\" || exit 91\n"
            "touch \"$AGENT/models-store.json\"\n"
            "if [ \"${FAKE_CHILD_SLEEP:-0}\" = 1 ]; then sleep 30; fi\n"
            "if [ \"${FAKE_CHILD_EXIT:-0}\" != 0 ]; then exit \"${FAKE_CHILD_EXIT}\"; fi\n"
            "exit 0\n"
        )
        (self.bin / "pi").write_text(child_script)
        (self.bin / "node").write_text(child_script)
        (self.bin / "frida-mobile-mcp").write_text("#!/bin/sh\nexit 0\n")
        (self.bin / "pi").chmod(0o755)
        (self.bin / "node").chmod(0o755)
        (self.bin / "frida-mobile-mcp").chmod(0o755)
        self.env = os.environ.copy()
        self.env.update({
            "HOME": str(self.home),
            "PATH": f"{self.bin}:{self.env['PATH']}",
            "PI_APPSEC_AGENT_DIR": str(self.agent),
        })
        self.script = Path(__file__).resolve().parents[1] / "scripts" / "run-pi.sh"

    def tearDown(self):
        self.temp.cleanup()

    def assert_cleanup_and_preservation(self):
        self.assertEqual(list(self.agent.glob("run.*")), [])
        for name in ("models.json", "auth.json", "settings.json"):
            self.assertEqual((self.agent / name).read_text(), f"preexisting-{name}")
            self.assertEqual((self.home / ".pi" / "agent" / name).read_text(), f"fixture-{name}")

    def run_script(self, *args):
        return subprocess.run(["bash", str(self.script), *args], env=self.env, timeout=5)

    def test_cleanup_on_normal_exit(self):
        result = self.run_script("--version")
        self.assertEqual(result.returncode, 0)
        self.assert_cleanup_and_preservation()

    def test_cleanup_and_exit_code_on_pi_error(self):
        self.env["FAKE_CHILD_EXIT"] = "7"
        result = self.run_script("--version")
        self.assertEqual(result.returncode, 7)
        self.assert_cleanup_and_preservation()

    def test_cleanup_and_exit_code_on_node_error(self):
        self.env["FAKE_CHILD_EXIT"] = "9"
        result = self.run_script("--live-harness")
        self.assertEqual(result.returncode, 9)
        self.assert_cleanup_and_preservation()

    def run_signal_test(self, sig):
        self.env["FAKE_CHILD_SLEEP"] = "1"
        process = subprocess.Popen(["bash", str(self.script), "--version"], env=self.env, start_new_session=True)
        time.sleep(0.3)
        os.killpg(process.pid, sig)
        process.wait(timeout=5)
        self.assertNotEqual(process.returncode, 0)
        self.assert_cleanup_and_preservation()

    def test_cleanup_on_ctrl_c(self):
        self.run_signal_test(signal.SIGINT)

    def test_cleanup_on_term(self):
        self.run_signal_test(signal.SIGTERM)

    def test_two_consecutive_runs_leave_no_temporary_configuration(self):
        first = self.run_script("--version")
        second = self.run_script("--version")
        self.assertEqual((first.returncode, second.returncode), (0, 0))
        self.assert_cleanup_and_preservation()


if __name__ == "__main__":
    unittest.main()
