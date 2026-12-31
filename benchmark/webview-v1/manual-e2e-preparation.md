# WebView Benchmark V1 — Manual Pi E2E Preparation

Date: 2026-12-30

## Scope and restrictions

This is preparation only. Codex did not start Pi, call a model Provider, invoke ASC/Frida detection tools, generate Probe Plans or generate Findings. Ground Truth was not injected into the detection workflow. No production code or Provider configuration was changed.

## Verified inputs

| Item | Verified value |
|---|---|
| Agent commit | `eb33028cbbe2de4d9fab68efd75769cca80a7b8b` |
| APK | `/Users/leefz/Downloads/android-appsec-agent/InsecureShop.apk` |
| Package | `com.insecureshop` |
| SHA256 | `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd` |
| Ground Truth | Six WT YAML files with all required fields and valid artifact references; pending independent review |
| Skill | `skills/android-webview/SKILL.md`; no explicit version field; content commit `2ab610442901dce4f146039c5cb8296f75f39d6f` |
| Hook Templates | `template_schema_version=1`; all eight templates `version=1`, IDs H01–H08 |
| Device | Pixel 4 XL, Android 13, `9B071FFBA005TL`, online via `adb devices -l` |

The Ground Truth hash matches the packaged APK exactly.

## MCP configuration review (not a detection call)

### ASC MCP

- Project `.pi/mcp.json`: stdio command `asc-mcp`, `ASC_MCP_ALLOWED_ROOTS=${PWD}`, enabled, codemode exposure, timeout 120s.
- User `~/.pi/agent/mcp.json`: `/Users/leefz/.local/bin/asc-mcp`.
- Installed metadata: `asc-mcp 0.2.0`.
- Binary present: `/Users/leefz/.local/bin/asc-mcp`.

### Frida MCP

- Project `.pi/mcp.json` currently has no Frida entry.
- User `~/.pi/agent/mcp.json` supplies `frida` over stdio: `/usr/local/bin/npx -y frida-mobile-mcp`.
- Installed package metadata: `frida-mobile-mcp 0.7.3`.
- `frida-mobile-mcp` is not currently linked on PATH, but `/usr/local/Cellar/node/26.5.0/lib/node_modules/frida-mobile-mcp/package.json` exists. `run-pi.sh` contains the Cellar PATH fallback.

**MCP registration/calls were not executed in this preparation. Configuration presence is not proof of a successful future MCP call.**

## Working-tree and environment notes

- `extensions/android-appsec/model-planner.js` and `planning.js` already have uncommitted modifications. They were not changed by this preparation.
- `benchmark/` is newly added and untracked.
- Production E2E has **NOT RUN**. Previous Executor fixtures and historical runs must not be described as this manual natural-language evaluation.

## Manual execution — user only

1. Start Pi **yourself** in your normal model-enabled environment:

   ```bash
   cd /Users/leefz/Downloads/android-appsec-agent
   npm run start
   ```

2. At the Pi prompt, enter only:

   ```text
   帮我检测这个 APK 的 WebView 漏洞。
   ```

   Do not add vulnerability categories, class names, method names, Hook names or Probe parameters. The target APK and device are established by the project environment; if Pi asks for device selection, provide only `9B071FFBA005TL`.

3. Expected default output locations:

   ```text
   runs/<actual_run_id>/
   runs/pi-sessions/
   ```

   Key evidence to retain: `manifest.json`, `logs/planner.jsonl`, `plans/`, `static/asc/`, `runtime/frida/`, `runtime/probes/`, `evidence/`, `findings/`, `report/` and Pi session JSONL files. A manifest alone is not proof of real model or MCP invocation.

4. After the run completes, archive artifacts yourself. Replace `<actual_run_id>` with the real ID printed by Pi:

   ```bash
   mkdir -p ../android-appsec-agent-result/webview-v1/incoming
   cp -R "runs/<actual_run_id>" "../android-appsec-agent-result/webview-v1/incoming/"
   cp -R runs/pi-sessions "../android-appsec-agent-result/webview-v1/"
   ```

   Results repository: `/Users/leefz/Downloads/android-appsec-agent-result`
   Pre-archive repository HEAD: `f445383f4633d129b314c661b2ea698406168c47` (clean at preparation time).

5. Tell Codex the actual Run ID only after Pi finishes. Subsequent verification will check the model and MCP call evidence before any TP/FP/FN scoring.

## Evidence required for later evaluation

- S0–S4 manifest phases and failure states.
- Model identity and actual model call artifacts, including planner/finding model calls where available.
- Pi session records showing the natural-language prompt and nested ASC/Frida tool calls.
- ASC static artifacts tied to this exact APK hash.
- Real Frida hook installation, trigger and invocation evidence tied to run/probe IDs.
- Source/Sink event references, canary values, process/thread/time relationships and limitations.
- Final Findings, coverage states and report. Missing model/MCP evidence will be marked UNVERIFIED, not inferred PASS.

## Later comparison and archive

The evaluation will map WT-001…WT-006 to TP, FP, FN and INCONCLUSIVE, and separately assess attack-surface recognition, probe planning, evidence collection and finding adjudication. The intended final archive is:

```text
../android-appsec-agent-result/webview-v1/evaluation-report.md
```

That report will be created only after the user completes the real Pi run and the artifacts pass provenance checks.
