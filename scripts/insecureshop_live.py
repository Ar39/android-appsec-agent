"""Run the unmodified Planner against real MCP servers and the real Android device."""
from pathlib import Path
import os
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
env = os.environ.copy()
env["PI_MANAGED_INSTALL_ROOT"] = str(Path.home() / ".pi" / "agent" / "install")
result = subprocess.run(
    ["node", str(root / "scripts" / "insecureshop-live.mjs")],
    cwd=root,
    env=env,
    check=False,
)
sys.exit(result.returncode)
