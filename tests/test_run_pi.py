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
        (self.bin / "pi").write_text(
            "#!/bin/sh\n"
            "touch \"$PI_APPSEC_AGENT_DIR/models-store.json\"\n"
            "if [ \"${FAKE_PI_SLEEP:-0}\" = 1 ]; then sleep 30; fi\n"
            "exit \"${FAKE_PI_EXIT:-0}\"\n"
        )
        (self.bin / "pi").chmod(0o755)
        self.env = os.environ.copy()
        self.env.update({
            "HOME": str(self.home),
            "PATH": f"{self.bin}:{self.env['PATH']}",
            "PI_APPSEC_AGENT_DIR": str(self.agent),
        })
        self.script = Path(__file__).resolve().parents[1] / "scripts" / "run-pi.sh"

    def tearDown(self):
        self.temp.cleanup()

    def assert_credentials_removed(self):
        for name in ("models.json", "auth.json", "models-store.json"):
            self.assertFalse((self.agent / name).exists(), name)
        self.assertTrue((self.agent / "settings.json").exists())

    def test_cleanup_on_normal_exit(self):
        result = subprocess.run(["bash", str(self.script), "--version"], env=self.env, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assert_credentials_removed()

    def test_cleanup_on_error_exit(self):
        self.env["FAKE_PI_EXIT"] = "7"
        result = subprocess.run(["bash", str(self.script), "--version"], env=self.env, timeout=5)
        self.assertEqual(result.returncode, 7)
        self.assert_credentials_removed()

    def test_cleanup_on_signal(self):
        self.env["FAKE_PI_SLEEP"] = "1"
        process = subprocess.Popen(
            ["bash", str(self.script), "--version"],
            env=self.env,
            start_new_session=True,
        )
        time.sleep(0.3)
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=5)
        self.assertNotEqual(process.returncode, 0)
        self.assert_credentials_removed()


if __name__ == "__main__":
    unittest.main()
