import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ArtifactStore } from "../extensions/android-appsec/artifacts.js";
import { materializeProbePlan, manifestReachability } from "../extensions/android-appsec/planning.js";
import { strictCanaryValidation, validateEvidence } from "../extensions/android-appsec/validation.js";
import { messagesFrom, verifyTemplate } from "../extensions/android-appsec/dynamic.js";
import { plannerOutputFixture, staticFixture, manifestFixture, resultFixture, invocationFixture } from "./fixtures.js";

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
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [hit])], packageName: "com.insecureshop" });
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
