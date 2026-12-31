# WebView Detection Benchmark V1 — B1

## Status

**WT-006 independent evidence has been accepted and its Ground Truth is now VULNERABLE. The overall metadata status remains PENDING_INDEPENDENT_REVIEW; B2 is NOT STARTED.**

This benchmark records independently reviewed Ground Truth for the packaged InsecureShop APK. Agent findings are used only as discovery hints. Static confirmation, dynamic coverage and invocation-level association are deliberately separate.

## APK identity

- Package: `com.insecureshop`
- APK: `InsecureShop.apk`
- SHA256: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- Manifest targetSdk: 29
- Device: Pixel 4 XL, Android 13, `9B071FFBA005TL`
- Primary evidence run: `run_20261230T070429Z_62c48e85`

## Ground Truth summary

| Case | Category | Expected status | Static status | Dynamic status | Confidence |
|---|---|---|---|---|---|
| WT-001 | JavaScript Bridge exposure | NOT_VULNERABLE | No direct bridge registration found | NOT_REACHED | MEDIUM |
| WT-002 | Deep Link URL injection | VULNERABLE | CONFIRMED | Confirmed URL data flow; root invocation unavailable | HIGH |
| WT-003 | SSL error handling | VULNERABLE | CONFIRMED | NOT_REACHED | HIGH |
| WT-004 | File access configuration | INCONCLUSIVE | Risk confirmed | NOT_REACHED | MEDIUM |
| WT-005 | JavaScript execution and URL loading | INCONCLUSIVE | Configuration confirmed | URL load observed; script execution not reached | MEDIUM |
| WT-006 | Intent Redirection | VULNERABLE | SOURCE_TO_SINK_VERIFIED | CONFIRMED_EXTERNAL_PRIVATE_ACTIVITY_LAUNCH | HIGH |

### Confirmed vulnerable cases

- **WT-002**: externally supplied deep link/Intent URL reaches `loadUrl` without effective host allowlisting. Exact runtime canary values corroborate the static path, but root invocation association is not claimed.
- **WT-003**: `CustomWebViewClient.onReceivedSslError` proceeds on the valid non-null handler path and is registered to the WebView. Static evidence is sufficient without a dynamic SSL callback.
- **WT-006**: different-UID testing on Android 13 proves the redirection boundary. Direct PrivateActivity launch from UID 10298 was rejected by the non-exported boundary of UID 10292; the nested WebView2Activity path then produced PrivateActivity START from UID 10292 and Displayed. Scope is protected component launch, not a dynamically hooked loadUrl or arbitrary data/code access. Evidence: `../known-vulnerabilities/evidence/wt006/execution-report.md`.

### Confirmed non-vulnerable cases

- **WT-001**, scoped to direct JavaScript interface registration in the packaged DEX. This is not a claim about reflection, dynamically loaded code or every IPC/native bridge.

### Inconclusive cases

- **WT-004**: dangerous file URL configuration lacks controlled file content, cross-origin read and exfiltration proof.
- **WT-005**: JavaScript enablement and URL loading do not demonstrate attacker script execution or security impact.

## Evidence rules

- Dangerous APIs and configurations are not vulnerabilities by themselves.
- Static confirmation can stand alone when the complete code and registration chain is sufficient.
- Dynamic absence is `NOT_REACHED`, never automatic `NOT_VULNERABLE`.
- No invocation ID or runtime event is invented. Where root context is absent, the case explicitly records that limitation.
- Ground Truth acceptance by independent review is required before B2.

See `evidence-index.md` for exact artifacts and `ground-truth/WT-001.yaml` through `WT-006.yaml` for the complete case definitions.

## WT-006 accepted runtime update

- Test time: `2026-12-31T01:53:06Z` on Pixel 4 XL Android 13, serial `9B071FFBA005TL`; initial offline state was historical only. Final device query at `2026-12-31T02:10:32Z` remained online; session released and external probe uninstalled.
- Target APK SHA256: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`.
- External UID 10298 direct PrivateActivity launch: rejected with `SecurityException` / `not exported from uid 10292`.
- Normal URL-only control: WebView2Activity Displayed.
- Nested Intent path: WebView2Activity from UID 10298, followed by PrivateActivity START from UID 10292 and Displayed.
- Positive and negative logcat: `../known-vulnerabilities/evidence/wt006/logcat-wt006-20261231T015031Z.txt`.
- Full commands and cleanup: `../known-vulnerabilities/evidence/wt006/execution-report.md`.
- Limitation: `PrivateActivity.loadUrl(canary)` was not directly hooked; no arbitrary sensitive-data access or arbitrary code execution is claimed.
