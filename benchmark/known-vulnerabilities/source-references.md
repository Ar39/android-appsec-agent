# Sources and Evidence Method — Known Vulnerability Inventory

## Public discovery sources

The five downloaded references and their readability, authorship, dates, coverage and modification limits are audited in `README.md`. The official 19-category source is:

- https://raw.githubusercontent.com/optiv/InsecureShop/main/README.md
- Local original body: `references/official-insecureshop-readme.md`

Third-party and academic sources supplement public attack-surface and exploitation hypotheses only. Their `MEDIUM` or `CONTEXT_ONLY` confidence does not establish fixed-APK status. Part 2 explicitly uses a patched APK, and the academic paper discusses modifying/recompiling InsecureShop; neither is treated as current runtime Ground Truth.

## Fixed target identity

- `InsecureShop.apk`
- SHA256: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- Package: `com.insecureshop`
- targetSdk: 29
- Fresh local decompilation: Apktool 3.0.3
- Durable code/resource excerpts: `evidence/`
- Full-DEX bridge/reflection search summary: `evidence/static-search-summary.json`

## Existing runtime corroboration

The primary run is `runs/run_20261230T070429Z_62c48e85/`. Its manifest binds the exact APK hash and Pixel 4 XL serial `9B071FFBA005TL`; it is explicitly an **Executor fixture, not an LLM natural-language E2E run**.

Only objective ASC, Session/Trigger and Frida artifacts are used. WT-002 has matching runtime URL canaries with limited invocation association. WT-003, WT-004 and WT-005 do not acquire the missing runtime security impact from this fixture. The earlier historical runtime scan found no `extra_intent` or `PrivateActivity` artifact; report Finding text alone was rejected. A subsequent independent external-probe run on 2026-12-31 has now supplied direct negative, normal-control and nested-positive ActivityTaskManager evidence under `evidence/wt006/`.

The primary report is `runs/run_20261230T070429Z_62c48e85/report/report.md`. Its VULNERABLE, INCONCLUSIVE, BLOCKED and NOT_REACHED language is not copied into the 19-item inventory without independent code review.

## Evidence rules

1. Public disclosure, fixed-APK implementation and runtime coverage are separate facts.
2. Dangerous APIs/configuration alone do not establish exploitable impact.
3. `INCONCLUSIVE` is retained when Android system behavior, external preconditions or remote authorization are unresolved.
4. `IMPLEMENTATION_PRESENT_NOT_EXPLOITABLE` requires a concrete demonstrated barrier and is not synonymous with `CONFIRMED_NOT_VULNERABLE`.
5. No hook hit is not evidence of safety; dynamic non-coverage remains visible.
6. No Pi natural-language E2E, arbitrary Frida script, ADB shell command, UI exploration or external vulnerability-platform test was performed in this audit.

## WT-006 device follow-up

`evidence/wt006/execution-report.md` records the successful Android 13 external Intent test. Direct PrivateActivity launch from UID 10298 was rejected by the non-exported boundary of UID 10292; the nested WebView2 path then produced PrivateActivity START from UID 10292 and Displayed. This confirms protected component launch only, not a hooked loadUrl canary. The external probe was removed after evidence collection and the session was released.
