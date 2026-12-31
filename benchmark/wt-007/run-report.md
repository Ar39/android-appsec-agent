# WT-007 Run Summary

- expected_status: VULNERABLE
- static_status: CONFIRMED
- dynamic_status: CONFIRMED_SUFFIX_BYPASS_URL_LOAD
- P: POSITIVE_CONTROL_PASS
- N: NEGATIVE_CONTROL_PASS (loadUrl(null), not evil URL acceptance)
- B1: CONFIRMED_SUFFIX_BYPASS_URL_LOAD
- B2: CONFIRMED_SUFFIX_BYPASS_URL_LOAD

Scope is limited to an attacker-controlled URL passing the incorrect full-string suffix check and reaching WebView.loadUrl. No JavaScript, file disclosure, exfiltration or code-execution claim is made.

Corrected derived report: `benchmark/wt-007/wt-007-report.md`
Structured validation: `benchmark/wt-007/wt-007-validation.json`
Event index: `benchmark/wt-007/evidence-index.json`
