# Cross-App Generalization Design Constraint

## Product objective

The Android AppSec Agent must detect equivalent Android and WebView security risks **across different applications**. InsecureShop is a benchmark target, not the product architecture or a set of detection rules.

The intended product evaluates each application's own code, components, data flows, protections and runtime evidence. Detection capability must not depend on having seen InsecureShop source code, Ground Truth, class names or URLs.

## Benchmark role

InsecureShop supplies known-vulnerability Ground Truth and repeatable validation for a fixed APK. Benchmark artifacts, canaries and analysis scripts belong to evaluation only. They must not become target-specific assumptions in generic Planner, detection, Executor, Validator or Finding logic.

A benchmark-specific script may verify benchmark evidence, as `benchmark/wt-007-analysis-script.py` does. Such a script is not a generic detector and is not evidence that cross-app generalization has been independently accepted.

## Generic detection requirements

Generic analysis must use reusable Android and WebView security semantics, including:

- WebView identification, construction and initialization.
- Untrusted sources such as Intents, deep links, broadcasts, providers, files, network content and IPC.
- Data flow into WebView navigation, content loading and execution sinks.
- URL scheme, host, port, path and validation semantics, including parsing-versus-string-check differences.
- WebView settings and their security meaning in the actual execution context.
- SSL error handling, including proceed/cancel control flow and client registration.
- Intent, activity, service, receiver, provider and UID/component boundaries.
- Broadcast-driven navigation and component reachability.
- File-origin, local-resource, URI-grant and storage security conditions.
- Relevant runtime behavior, attacker-controlled values and demonstrated security impact.

Generic Android API names and reusable security rules are allowed. Generic detection must **not require fixed**:

- Package names.
- Activity, class or method names specific to InsecureShop.
- URLs, domains or trusted-host strings.
- Test canaries or canary formats.
- Fixed call-chain layouts or fixed register/offset layouts.
- Hardcoded benchmark-specific conclusions.

Names discovered from the target APK may be used as evidence about that target, but they must be derived at analysis time rather than embedded as product assumptions.

## Evidence principle

Finding `WebView.loadUrl()` or a dangerous setting is not sufficient to establish a vulnerability. The Agent must evaluate:

1. Whether an attacker can control the relevant input.
2. Whether the input and affected component are reachable under the actual Manifest and execution preconditions.
3. Which validations and protections apply, and whether they are effective.
4. Whether the relevant branch and sink execute in the claimed context.
5. Whether evidence supports the stated security impact, without expanding beyond that impact.

Static implementation, potential danger, attacker-controlled input, triggerability and security impact are separate evidence levels. Dynamic entry alone is not target impact, and absence of a hook hit is not proof of safety. When any required link is unresolved, the result must remain `INCONCLUSIVE` rather than inherit a benchmark conclusion.

## Architecture boundary

- **Generic implementation:** target-independent security semantics, attack-surface reasoning, data-flow analysis, probe planning and evidence adjudication.
- **Benchmark layer:** fixed APK identity, known answers, benchmark-specific canaries, expected control results and evaluation reports.
- **Forbidden leakage:** benchmark package/class/domain names, expected findings or fixed control-flow templates entering generic detection rules.

No new execution engine, database, agent or abstraction is required by this constraint.

## Future evaluation stages

1. **InsecureShop known-vulnerability benchmark:** verify known cases and evidence quality against the fixed APK.
2. **Cross-App benchmark:** evaluate independently selected applications with separately reviewed Ground Truth to detect target-specific assumptions.
3. **Unseen-app evaluation:** evaluate applications not used during rule design or benchmark tuning to test generalization beyond benchmark-specific rules.

These stages are evaluation requirements only. This task does not implement the Cross-App benchmark and does not claim that generalization has been independently accepted.
