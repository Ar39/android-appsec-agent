# Evidence Index — WebView V1

Primary evidence run: `run_20261230T070429Z_62c48e85`.

## Identity and Manifest

| Evidence | Artifact | Purpose |
|---|---|---|
| APK SHA256 | `InsecureShop.apk` | `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd` |
| ASC summary | `runs/run_20261230T070429Z_62c48e85/static/asc/raw/s0_summary.json` | Package, hash, SDK and artifact identity |
| Manifest | `runs/run_20261230T070429Z_62c48e85/static/asc/raw/manifest.json` | targetSdk, components, exported and intent filters |

## Static evidence by case

| Case | Static artifacts |
|---|---|
| WT-001 | `static/asc/raw/references_addJavascriptInterface.json`, `source_com_insecureshop_WebViewActivity.json`, `source_com_insecureshop_WebView2Activity.json` |
| WT-002 | `static/asc/raw/manifest.json`, `source_com_insecureshop_WebViewActivity.json`, `disassemble_sm_003.json`, `source_com_insecureshop_WebView2Activity.json` |
| WT-003 | `source_com_insecureshop_util_CustomWebViewClient.json`, `disassemble_sm_064.json`, `disassemble_sm_057.json` |
| WT-004 | `source_com_insecureshop_WebViewActivity.json`, `source_com_insecureshop_WebView2Activity.json`, `source_com_insecureshop_PrivateActivity.json`, `manifest.json` |
| WT-005 | `source_com_insecureshop_WebViewActivity.json`, `references_evaluateJavascript.json`, `references_addJavascriptInterface.json` |
| WT-006 | `source_com_insecureshop_WebView2Activity.json`, `disassemble_sm_024.json`, `disassemble_sm_033.json`, `manifest.json` |

Paths in the table are relative to `runs/run_20261230T070429Z_62c48e85/static/asc/raw/` unless a full run-relative path is already shown.

## Dynamic evidence

| Probe | Evidence | Interpretation |
|---|---|---|
| probe_001 | `runtime/probes/probe_001_attempt_0.json`; `evidence/executor_validation.json` `probes[0]` | Exact DeepLink canary in Uri query result and loadUrl. Same PID/thread and ordered onCreate frames; invocation association remains false. |
| probe_002 | `runtime/probes/probe_002_attempt_0.json`; `evidence/executor_validation.json` `probes[1]` | Exact full Intent canary in Bundle.getString and loadUrl; parameters are not truncated. No root invocation context. |
| probe_003 | `runtime/probes/probe_003_attempt_0.json`; `evidence/executor_validation.json` `probes[2]` | Hooks installed and trigger succeeded, but SSL callback was not reached. |
| Intent redirection | `evidence/executor_validation.json` `evidence_catalog` entries with `intent_redirections` | Original DEX offsets, register and null guard. Target component remains null/unproven. |
| File URL configuration | `static/asc/raw/source_com_insecureshop_WebViewActivity.json` and related classes | Static configuration only; no file exploitation evidence. |
| Lease | `runtime/sessions/release.json` | Device session released after evidence collection. |
| WT-006 external runtime | `../known-vulnerabilities/evidence/wt006/execution-report.md`; `../known-vulnerabilities/evidence/wt006/logcat-wt006-20261231T015031Z.txt` | Android 13 different-UID test: direct UID 10298 launch rejected by UID 10292 non-exported boundary; URL-only WebView2 control Displayed; nested path produced PrivateActivity START from UID 10292 and Displayed. Protected component launch confirmed; loadUrl canary was not hooked. |
| WT-006 session and cleanup | `../known-vulnerabilities/evidence/wt006/runtime/release-output.json`; `../known-vulnerabilities/evidence/wt006/runtime/uninstall-output.txt` | Session released and external probe removed after evidence collection. |

## Missing evidence and limits

1. Current Frida messages do not provide a real `root_invocation_id` or root method signature. No full same-invocation claim is made.
2. No controlled `file://` payload, cross-origin read or exfiltration evidence exists for WT-004.
3. WT-005 has URL load evidence, not attacker JavaScript execution evidence.
4. WT-006 protected component launch is confirmed by different-UID positive/negative runtime evidence. `PrivateActivity.loadUrl(canary)` was not directly hooked; no arbitrary sensitive-data access or arbitrary code execution is claimed.
5. Dynamic SSL callback was not reached for WT-003; this is a coverage limitation, not a counter-example to the static chain.
6. Reflection, dynamically loaded code, native/IPC bridges and WebView renderer exploitation are outside this benchmark's confirmed coverage.

## Historical discovery references

`run_20261229T115206Z_395e3d3a` and `run_20261230T030448Z_b616525c` were used only for discovery comparison. They are not rewritten and are not presented as new dynamic tests for this benchmark.
