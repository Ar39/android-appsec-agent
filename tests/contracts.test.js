import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ArtifactStore } from "../extensions/android-appsec/artifacts.js";
import { materializeProbePlan, manifestReachability } from "../extensions/android-appsec/planning.js";
import { strictCanaryValidation, validateEvidence } from "../extensions/android-appsec/validation.js";
import { messagesFrom, verifyTemplate } from "../extensions/android-appsec/dynamic.js";
import { plannerOutputFixture, staticFixture, manifestFixture, resultFixture, invocationFixture, sourceInvocationFixture } from "./fixtures.js";

function planFixture() {
  return materializeProbePlan(plannerOutputFixture(), {
    runId: "run_unit", targetApk: "/tmp/InsecureShop.apk", packageName: "com.insecureshop", staticResult: staticFixture(),
  });
}

test("artifact run is unique, traced, and lock is released", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appsec-artifacts-"));
  const store = ArtifactStore.create(root);
  try {
    store.initializeManifest({ package: "com.example", apk_sha256: "abc" }, { serial: "device" });
    store.setPhase("S0", "completed");
    const manifest = store.readJson("manifest.json");
    assert.equal(manifest.phases.S0.status, "completed");
    assert.ok(manifest.created_at);
    assert.equal(manifest.source_tool, "pi-planner");
    assert.ok(fs.existsSync(store.resolve(".run.lock")));
  } finally {
    const runRoot = store.runRoot;
    store.close();
    assert.equal(fs.existsSync(path.join(runRoot, ".run.lock")), false);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("probe triggers derive from model plan plus Manifest enforcement", () => {
  const plan = planFixture();
  assert.equal(plan.probes.length, 1);
  const probe = plan.probes[0];
  assert.equal(probe.trigger.type, "deeplink");
  assert.ok(probe.trigger.value.startsWith("insecureshop://com.insecureshop/web?url="));
  assert.deepEqual(probe.trigger.allowed_schemes, ["insecureshop"]);
  assert.equal(probe.canary_url.includes(probe.canary_nonce), true);
  assert.equal(probe.canary_url.includes("probe_001"), true);
  assert.equal(probe.finding_candidate_id, "candidate_url");
  assert.equal(probe.hook_targets[0].template_id, "H03_URL_LOAD");
});

test("Manifest reachability stays separate from ADB trigger capability", () => {
  const manifest = staticFixture().manifest;
  assert.equal(manifestReachability(manifest, "com.insecureshop.WebViewActivity"), "PUBLIC");
  assert.equal(manifestReachability(manifest, "com.insecureshop.PrivateActivity"), "NOT_EXPORTED");
  assert.equal(manifestReachability(manifest, "com.insecureshop.util.CustomWebViewClient"), "NOT_COMPONENT");
  manifest.components[0].effective_permission = "com.example.permission";
  assert.equal(manifestReachability(manifest, "com.insecureshop.WebViewActivity"), "PERMISSION_PROTECTED");
});

test("strict Canary rejects ordinary loadUrl, partial values and missing Canary", () => {
  const probe = planFixture().probes[0];
  const ordinary = resultFixture(probe, [invocationFixture(probe, ["https://example.com/ordinary"] )]);
  assert.equal(strictCanaryValidation(probe, ordinary).status, "NOT_OBSERVED");
  const normalized = resultFixture(probe, [invocationFixture(probe, [probe.canary_url.split("&nonce=")[0]])]);
  assert.equal(strictCanaryValidation(probe, normalized).status, "MISMATCHED");
  assert.equal(strictCanaryValidation({ ...probe, canary_url: null }, normalized).status, "MISSING_CANARY");
  const exact = resultFixture(probe, [invocationFixture(probe, [probe.canary_url])]);
  assert.equal(strictCanaryValidation(probe, exact).status, "MATCHED");
});

test("Evidence Validator separates install status from actual method invocation", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const installOnly = [{ script_id: "script_0", timestamp: Date.parse("2026-12-29T00:00:05.000Z"), type: "hook_status", payload: { method: probe.hook_targets[0].method, status: "hook_installed" } }];
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, installOnly)], packageName: "com.insecureshop" });
  assert.equal(validation.probes[0].facts.required_hooks_installed, true);
  assert.equal(validation.probes[0].facts.target_path_reached, false);
  assert.equal(validation.probes[0].dynamic_evidence_ids.length, 0);
  assert.equal(validation.coverage_complete, false);
});

test("Evidence Validator verifies run, process, time, method and strict Canary", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const hit = invocationFixture(probe, [probe.canary_url]);
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [hit, sourceInvocationFixture(probe)])], packageName: "com.insecureshop" });
  assert.equal(validation.target_identity.verified, true);
  assert.equal(validation.probes[0].facts.target_path_reached, true);
  assert.equal(validation.probes[0].canary.status, "MATCHED");
  assert.equal(validation.probes[0].dynamic_evidence_ids[0], "dynamic_probe_001_0");
  const wrongProcess = resultFixture(probe, [hit], { frida_pid: 999 });
  const conflict = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [wrongProcess], packageName: "com.insecureshop" });
  assert.ok(conflict.conflicts.some((item) => item.includes("process identity")));
});

test("SSL proceed evidence requires exact callback method and descriptor", () => {
  const plan = planFixture();
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [], packageName: "com.insecureshop" });
  assert.equal(validation.evidence_catalog.static_sm_003.method_level_proceed_verified, true);
  const wrong = staticFixture();
  wrong.methods[2].method_name = "onOtherCallback";
  const invalid = validateEvidence({ manifest: manifestFixture(), staticResult: wrong, plan, probeResults: [], packageName: "com.insecureshop" });
  assert.equal(invalid.evidence_catalog.static_sm_003.method_level_proceed_verified, false);
});

test("hook templates reject unreviewed arbitrary methods", () => {
  assert.throws(() => verifyTemplate({ template_id: "H03_URL_LOAD", method: "com.example.Evil.run" }));
  assert.throws(() => verifyTemplate({ template_id: "H99_NOT_REGISTERED", method: "x.y.z" }));
  const valid = verifyTemplate({ template_id: "H03_URL_LOAD", method: "android.webkit.WebView.loadUrl(java.lang.String)" });
  assert.equal(valid.capture.log_args, true);
});

test("Frida messages are extracted from the actual nested result shape", () => {
  const hits = [{ type: "hook_invocation", payload: { method: "loadUrl" } }];
  assert.deepEqual(messagesFrom({ result: { messages: hits } }), hits);
  assert.deepEqual(messagesFrom({ result: { messages: [] } }), []);
});

test("exported defaults use targetSdk and return UNKNOWN for incomplete static facts", () => {
  const manifest = staticFixture().manifest;
  manifest.target_sdk = "31";
  assert.equal(manifestReachability(manifest, "com.insecureshop.WebViewActivity"), "UNKNOWN");
  manifest.target_sdk = "30";
  assert.equal(manifestReachability(manifest, "com.insecureshop.WebViewActivity"), "PUBLIC");
  manifest.target_sdk = "not-a-number";
  assert.equal(manifestReachability(manifest, "com.insecureshop.WebViewActivity"), "UNKNOWN");
  manifest.target_sdk = "29";
  manifest.components[0].intent_actions = undefined;
  assert.equal(manifestReachability(manifest, "com.insecureshop.WebViewActivity"), "UNKNOWN");
  manifest.components[0].intent_actions = [];
  assert.equal(manifestReachability(manifest, "com.insecureshop.WebViewActivity"), "NOT_EXPORTED");
});

test("planned triggerability and actual triggered never change external reachability", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const hit = invocationFixture(probe, [probe.canary_url]);
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [hit])], packageName: "com.insecureshop" });
  const facts = validation.probes[0].facts;
  assert.equal(facts.externally_reachable, true);
  assert.equal(facts.test_triggerable, true);
  assert.equal(facts.triggered, true);
  assert.equal(facts.adb_trigger_is_not_external_reachability, true);
  const privatePlan = planFixture();
  privatePlan.probes[0].externally_reachable = false;
  privatePlan.probes[0].manifest_reachability = "NOT_EXPORTED";
  const privateValidation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan: privatePlan, probeResults: [resultFixture(privatePlan.probes[0], [hit])], packageName: "com.insecureshop" });
  assert.equal(privateValidation.probes[0].facts.externally_reachable, false);
  assert.equal(privateValidation.probes[0].facts.triggered, true);
});

test("Intent URL source can be confirmed only with exact Canary and source evidence", () => {
  const output = plannerOutputFixture();
  output.candidates[0].affected_component = "com.insecureshop.WebView2Activity";
  output.candidates[0].entry_component = "com.insecureshop.WebView2Activity";
  output.candidates[0].source = "Intent url string extra";
  output.candidates[0].static_evidence_refs = ["sm_002"];
  output.probes[0].source = "Intent url string extra";
  output.probes[0].static_evidence_refs = ["sm_002"];
  output.probes[0].trigger = { type: "intent", activity: "com.insecureshop.WebView2Activity", action: "com.insecureshop.action.WEBVIEW", string_extras: { url: "{{CANARY_URL}}" } };
  const plan = materializeProbePlan(output, { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult: staticFixture() });
  const probe = plan.probes[0];
  const hit = invocationFixture(probe, [probe.canary_url]);
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [hit, sourceInvocationFixture(probe)])], packageName: "com.insecureshop" });
  assert.ok(validation.probes[0].facts.url_evidence_states.includes("UNTRUSTED_URL_SOURCE_IDENTIFIED"));
  assert.ok(validation.probes[0].facts.url_evidence_states.includes("URL_SOURCE_TO_LOAD_CONFIRMED"));
  assert.ok(validation.probes[0].facts.url_evidence_states.includes("CANARY_MATCHED"));
});

test("Hook invocation without untrusted source evidence remains ATTACK_PATH_UNCONFIRMED", () => {
  const output = plannerOutputFixture();
  output.candidates[0].source = "unknown";
  output.candidates[0].external_attack_claimed = false;
  output.probes[0].source = "unknown";
  const plan = materializeProbePlan(output, { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult: staticFixture() });
  const probe = plan.probes[0];
  const hit = invocationFixture(probe, [probe.canary_url]);
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [hit])], packageName: "com.insecureshop" });
  const states = validation.probes[0].facts.url_evidence_states;
  assert.ok(states.includes("URL_LOAD_OBSERVED"));
  assert.ok(states.includes("ATTACK_PATH_UNCONFIRMED"));
  assert.equal(states.includes("URL_SOURCE_TO_LOAD_CONFIRMED"), false);
});

test("Lease tokens beginning with dash are passed as one argparse value", async () => {
  const { SessionRunner } = await import("../extensions/android-appsec/session-runner.js");
  const runner = new SessionRunner({}, { projectRoot: "/tmp", runId: "run_unit" });
  const args = runner.leaseArgs({ device_serial: "device", session_id: "session", lease_token: "-leading-token", fencing_token: 1 });
  assert.ok(args.includes("--lease-token=-leading-token"));
});

test("dynamic acquisition failure preserves the original error without store ReferenceError", async () => {
  const { runDynamicProbes } = await import("../extensions/android-appsec/dynamic.js");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "dynamic-blocked-"));
  const store = ArtifactStore.create(root);
  try {
    store.initializeManifest({ package: "com.example", apk_sha256: "abc" }, { serial: "device" });
    const sessionRunner = { async acquire() { throw new Error("lease acquisition failed"); } };
    const probe = { probe_id: "probe_001", run_id: store.runId, hook_targets: [], trigger: { type: "activity", activity: "com.example.Main" } };
    const dynamic = await runDynamicProbes({ bridge: {}, sessionRunner, store, serial: "device", packageName: "com.example", probes: [probe] });
    assert.equal(dynamic.results[0].status, "BLOCKED");
    assert.ok(dynamic.results[0].limitations[0].includes("lease acquisition failed"));
    assert.equal(dynamic.results[0].limitations[0].includes("store is not defined"), false);
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});
