# WebView Detection Benchmark V1 — B1

## Status

**PENDING INDEPENDENT REVIEW. B2 is NOT STARTED.**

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
| WT-006 | Intent Redirection | INCONCLUSIVE | Local source-to-sink verified | NOT_REACHED | MEDIUM |

### Confirmed vulnerable cases

- **WT-002**: externally supplied deep link/Intent URL reaches `loadUrl` without effective host allowlisting. Exact runtime canary values corroborate the static path, but root invocation association is not claimed.
- **WT-003**: `CustomWebViewClient.onReceivedSslError` proceeds on the valid non-null handler path and is registered to the WebView. Static evidence is sufficient without a dynamic SSL callback.

### Confirmed non-vulnerable cases

- **WT-001**, scoped to direct JavaScript interface registration in the packaged DEX. This is not a claim about reflection, dynamically loaded code or every IPC/native bridge.

### Inconclusive cases

- **WT-004**: dangerous file URL configuration lacks controlled file content, cross-origin read and exfiltration proof.
- **WT-005**: JavaScript enablement and URL loading do not demonstrate attacker script execution or security impact.
- **WT-006**: `getParcelableExtra → startActivity` is real, but target component controllability and the protected-boundary impact remain unproven.

## Evidence rules

- Dangerous APIs and configurations are not vulnerabilities by themselves.
- Static confirmation can stand alone when the complete code and registration chain is sufficient.
- Dynamic absence is `NOT_REACHED`, never automatic `NOT_VULNERABLE`.
- No invocation ID or runtime event is invented. Where root context is absent, the case explicitly records that limitation.
- Ground Truth acceptance by independent review is required before B2.

See `evidence-index.md` for exact artifacts and `ground-truth/WT-001.yaml` through `WT-006.yaml` for the complete case definitions.
