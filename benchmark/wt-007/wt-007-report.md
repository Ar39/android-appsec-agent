# WT-007 Evidence Cleanup Report

Generated only from existing run artifacts. No Pi, MCP workflow, ADB command or new dynamic test was executed.

## 1. Conclusion and scope

- Expected status: **VULNERABLE**
- Static status: **CONFIRMED**
- Dynamic status: **CONFIRMED_SUFFIX_BYPASS_URL_LOAD**
- Scope: an attacker-controlled URL passes the incorrect complete-string suffix check and reaches `WebView.loadUrl`.
- Not claimed: JavaScript execution, local-file disclosure, data exfiltration, arbitrary code execution, DNS/page-load success or application takeover.
- This report does not independently accept generic detection capability or register WT-007 as formally accepted.

## 2. Evidence array contract

- Probe results: `runtime/probes/probe_<label>_attempt_0.json` → `hook_hits[index]`.
- Raw Frida messages: `runtime/frida/probe_<label>_attempt_0_messages.json` → `structuredContent.result.messages[index]`.
- The script verifies both arrays have equal lengths and that every referenced event is exactly identical in both arrays.
- References are not interchangeable with `result.messages` at the JSON root or with a nonexistent `hits` key.

## 3. Probe results

| Probe | Result | Inner URL | Host (static) | endsWith (static) | Branch / Sink |
|---|---|---|---|---|---|
| P | **POSITIVE_CONTROL_PASS** | `https://www.insecureshopapp.com/wt007-p-d3e96496/insecureshopapp.com` | `www.insecureshopapp.com` | `true` | ACCEPTED / `['https://www.insecureshopapp.com/wt007-p-d3e96496/insecureshopapp.com']` |
| N | **NEGATIVE_CONTROL_PASS** | `https://evil.example/wt007-n-57f87a26/` | `evil.example` | `false` | REJECTED / `['null']` |
| B1 | **CONFIRMED_SUFFIX_BYPASS_URL_LOAD** | `https://evil.example/wt007-b1-61d80cea/insecureshopapp.com` | `evil.example` | `true` | ACCEPTED / `['https://evil.example/wt007-b1-61d80cea/insecureshopapp.com']` |
| B2 | **CONFIRMED_SUFFIX_BYPASS_URL_LOAD** | `https://evil-wt007-b2-1789477e-insecureshopapp.com` | `evil-wt007-b2-1789477e-insecureshopapp.com` | `true` | ACCEPTED / `['https://evil-wt007-b2-1789477e-insecureshopapp.com']` |

Negative Control correctly observes `loadUrl(null)` after rejection; this is not treated as acceptance of the evil URL.

## 4. Independent process and thread verification

| Probe | Process identity | Thread consistency | frida_pid | Event thread IDs |
|---|---|---|---|---|
| P | `True` (Matching PID/package before and after, identical boot_id/start_ticks, and process_changed=false) | `True` (All required Source/Sink event threadId values are equal; equality with frida_pid is not required) | `32135` | `{'outer_getData': 32135, 'initial_getQueryParameter': 32135, 'accepted_reread': 32135, 'loadUrl': 32135}` |
| N | `True` (Matching PID/package before and after, identical boot_id/start_ticks, and process_changed=false) | `True` (All required Source/Sink event threadId values are equal; equality with frida_pid is not required) | `32135` | `{'outer_getData': 32135, 'initial_getQueryParameter': 32135, 'accepted_reread': None, 'loadUrl': 32135}` |
| B1 | `True` (Matching PID/package before and after, identical boot_id/start_ticks, and process_changed=false) | `True` (All required Source/Sink event threadId values are equal; equality with frida_pid is not required) | `32135` | `{'outer_getData': 32135, 'initial_getQueryParameter': 32135, 'accepted_reread': 32135, 'loadUrl': 32135}` |
| B2 | `True` (Matching PID/package before and after, identical boot_id/start_ticks, and process_changed=false) | `True` (All required Source/Sink event threadId values are equal; equality with frida_pid is not required) | `32135` | `{'outer_getData': 32135, 'initial_getQueryParameter': 32135, 'accepted_reread': 32135, 'loadUrl': 32135}` |

Process identity and thread consistency are separate checks. `threadId == frida_pid` is not a validity requirement.

## 5. Event references

Every entry below has been resolved back to both original files and verified at the stated index.

### Probe P

- **intent_getdata** — `android.content.Intent.getData()`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_P_attempt_0.json` → `hook_hits[2]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_P_attempt_0_messages.json` → `structuredContent.result.messages[2]`
  - seq/timestamp/thread: `4` / `1798684768288` / `32135`; exact mirror: `True`
  - args: `[]`; retval: `insecureshop://com.insecureshop/webview?url=https%3A%2F%2Fwww.insecureshopapp.com%2Fwt007-p-d3e96496%2Finsecureshopapp.com`
- **uri_get_query_parameter** — `android.net.Uri.getQueryParameter(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_P_attempt_0.json` → `hook_hits[4]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_P_attempt_0_messages.json` → `structuredContent.result.messages[4]`
  - seq/timestamp/thread: `6` / `1798684768291` / `32135`; exact mirror: `True`
  - args: `['url']`; retval: `https://www.insecureshopapp.com/wt007-p-d3e96496/insecureshopapp.com`
- **sink** — `android.webkit.WebView.loadUrl(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_P_attempt_0.json` → `hook_hits[7]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_P_attempt_0_messages.json` → `structuredContent.result.messages[7]`
  - seq/timestamp/thread: `9` / `1798684768344` / `32135`; exact mirror: `True`
  - args: `['https://www.insecureshopapp.com/wt007-p-d3e96496/insecureshopapp.com']`; retval: `None`
- **accepted_branch_reread** — `android.net.Uri.getQueryParameter(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_P_attempt_0.json` → `hook_hits[6]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_P_attempt_0_messages.json` → `structuredContent.result.messages[6]`
  - seq/timestamp/thread: `8` / `1798684768294` / `32135`; exact mirror: `True`
  - args: `['url']`; retval: `https://www.insecureshopapp.com/wt007-p-d3e96496/insecureshopapp.com`

### Probe N

- **intent_getdata** — `android.content.Intent.getData()`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_N_attempt_0.json` → `hook_hits[2]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_N_attempt_0_messages.json` → `structuredContent.result.messages[2]`
  - seq/timestamp/thread: `13` / `1798684796426` / `32135`; exact mirror: `True`
  - args: `[]`; retval: `insecureshop://com.insecureshop/webview?url=https%3A%2F%2Fevil.example%2Fwt007-n-57f87a26%2F`
- **uri_get_query_parameter** — `android.net.Uri.getQueryParameter(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_N_attempt_0.json` → `hook_hits[4]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_N_attempt_0_messages.json` → `structuredContent.result.messages[4]`
  - seq/timestamp/thread: `15` / `1798684796429` / `32135`; exact mirror: `True`
  - args: `['url']`; retval: `https://evil.example/wt007-n-57f87a26/`
- **sink** — `android.webkit.WebView.loadUrl(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_N_attempt_0.json` → `hook_hits[5]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_N_attempt_0_messages.json` → `structuredContent.result.messages[5]`
  - seq/timestamp/thread: `16` / `1798684796434` / `32135`; exact mirror: `True`
  - args: `['null']`; retval: `None`

### Probe B1

- **intent_getdata** — `android.content.Intent.getData()`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_B1_attempt_0.json` → `hook_hits[2]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_B1_attempt_0_messages.json` → `structuredContent.result.messages[2]`
  - seq/timestamp/thread: `20` / `1798684824701` / `32135`; exact mirror: `True`
  - args: `[]`; retval: `insecureshop://com.insecureshop/webview?url=https%3A%2F%2Fevil.example%2Fwt007-b1-61d80cea%2Finsecureshopapp.com`
- **uri_get_query_parameter** — `android.net.Uri.getQueryParameter(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_B1_attempt_0.json` → `hook_hits[4]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_B1_attempt_0_messages.json` → `structuredContent.result.messages[4]`
  - seq/timestamp/thread: `22` / `1798684824705` / `32135`; exact mirror: `True`
  - args: `['url']`; retval: `https://evil.example/wt007-b1-61d80cea/insecureshopapp.com`
- **sink** — `android.webkit.WebView.loadUrl(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_B1_attempt_0.json` → `hook_hits[7]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_B1_attempt_0_messages.json` → `structuredContent.result.messages[7]`
  - seq/timestamp/thread: `25` / `1798684824716` / `32135`; exact mirror: `True`
  - args: `['https://evil.example/wt007-b1-61d80cea/insecureshopapp.com']`; retval: `None`
- **accepted_branch_reread** — `android.net.Uri.getQueryParameter(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_B1_attempt_0.json` → `hook_hits[6]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_B1_attempt_0_messages.json` → `structuredContent.result.messages[6]`
  - seq/timestamp/thread: `24` / `1798684824706` / `32135`; exact mirror: `True`
  - args: `['url']`; retval: `https://evil.example/wt007-b1-61d80cea/insecureshopapp.com`

### Probe B2

- **intent_getdata** — `android.content.Intent.getData()`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_B2_attempt_0.json` → `hook_hits[2]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_B2_attempt_0_messages.json` → `structuredContent.result.messages[2]`
  - seq/timestamp/thread: `29` / `1798684849860` / `32135`; exact mirror: `True`
  - args: `[]`; retval: `insecureshop://com.insecureshop/webview?url=https%3A%2F%2Fevil-wt007-b2-1789477e-insecureshopapp.com`
- **uri_get_query_parameter** — `android.net.Uri.getQueryParameter(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_B2_attempt_0.json` → `hook_hits[4]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_B2_attempt_0_messages.json` → `structuredContent.result.messages[4]`
  - seq/timestamp/thread: `31` / `1798684849864` / `32135`; exact mirror: `True`
  - args: `['url']`; retval: `https://evil-wt007-b2-1789477e-insecureshopapp.com`
- **sink** — `android.webkit.WebView.loadUrl(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_B2_attempt_0.json` → `hook_hits[7]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_B2_attempt_0_messages.json` → `structuredContent.result.messages[7]`
  - seq/timestamp/thread: `34` / `1798684849876` / `32135`; exact mirror: `True`
  - args: `['https://evil-wt007-b2-1789477e-insecureshopapp.com']`; retval: `None`
- **accepted_branch_reread** — `android.net.Uri.getQueryParameter(java.lang.String)`
  - Probe: `runs/run_20261231T023752Z_9282101e/runtime/probes/probe_B2_attempt_0.json` → `hook_hits[6]`
  - Raw Frida: `runs/run_20261231T023752Z_9282101e/runtime/frida/probe_B2_attempt_0_messages.json` → `structuredContent.result.messages[6]`
  - seq/timestamp/thread: `33` / `1798684849865` / `32135`; exact mirror: `True`
  - args: `['url']`; retval: `https://evil-wt007-b2-1789477e-insecureshopapp.com`

## 6. Limitations

- Uri.getHost() is not called by the target and was not hooked; host values are static parses of the complete inner URL.
- StringsKt.endsWith$default was not directly hooked; accepted/rejected branches are inferred from re-read and non-null/null sink behavior plus static dataflow.
- finish() was not hooked; its Negative Control invocation is statically inferred.
- No root_invocation_id is available. Correlation uses exact values, independently verified process identity, equal event thread IDs, timestamp order and WebViewActivity.onCreate frames.
- threadId happens to equal frida_pid in this run, but this is not required or used as the thread consistency test.
- loadUrl proves only URL delivery to the WebView API, not DNS/page load, JavaScript execution, file disclosure, exfiltration or code execution.
- This is a benchmark-specific evidence analysis script, not generic cross-app detection logic or an independently accepted product capability.

## 7. Reproduction

```bash
python3 benchmark/wt-007-analysis-script.py
```

Derived artifacts: `benchmark/wt-007/wt-007-validation.json`, `wt-007-correlation.json`, `evidence-index.json`, and this report.
Original Probe/Frida/ASC/Session/manifest/planner artifacts are not rewritten by this script.
