"""Run the unmodified Planner against real MCP servers and the real Android device."""
from pathlib import Path
import glob
import os
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
env = os.environ.copy()
env["PI_MANAGED_INSTALL_ROOT"] = str(Path.home() / ".pi" / "agent" / "install")
for candidate in glob.glob("/usr/local/Cellar/node/*/bin/frida-mobile-mcp"):
    env["PATH"] = f"{Path(candidate).parent}:{env['PATH']}"
    break
if "--executor-fixture" in sys.argv:
    env["APPSEC_EXECUTOR_FIXTURE"] = "1"
result = subprocess.run(
    ["node", str(root / "scripts" / "insecureshop-live.mjs")],
    cwd=root,
    env=env,
    check=False,
)
sys.exit(result.returncode)
