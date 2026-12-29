import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ArtifactStore } from "../extensions/android-appsec/artifacts.js";
import { buildProbePlan } from "../extensions/android-appsec/planning.js";
import { untrustedUrlStatus, validateFindings } from "../extensions/android-appsec/validation.js";
import { messagesFrom, verifyTemplate } from "../extensions/android-appsec/dynamic.js";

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

function staticFixture() {
  return {
    manifest: {
      package_name: "com.insecureshop",
      xml: '<activity android:name="com.insecureshop.WebViewActivity"><data android:scheme="insecureshop" android:host="com.insecureshop"/></activity>',
      components: [
        { kind: "activity", name: "com.insecureshop.WebViewActivity", intent_actions: ["android.intent.action.VIEW"] },
        { kind: "activity", name: "com.insecureshop.WebView2Activity", intent_actions: ["com.insecureshop.action.WEBVIEW"] },
      ],
    },
    methods: [
      { method_id: "sm_001", reference_key: "loadUrl", class_name: "com.insecureshop.WebViewActivity", method_name: "onCreate", descriptor: "()V", artifact_path: "static/a.json" },
      { method_id: "sm_002", reference_key: "loadUrl", class_name: "com.insecureshop.WebView2Activity", method_name: "onCreate", descriptor: "()V", artifact_path: "static/b.json" },
    ],
    sources: {
      "com.insecureshop.WebViewActivity": 'getData(); getQueryParameter("url"); if ("/web") loadUrl(value);',
      "com.insecureshop.WebView2Activity": 'getDataString(); getString("url"); loadUrl(value);',
    },
    observations: [
      { observation_id: "obs_1", type: "webview_url_load", method_id: "sm_001", affected_component: "com.insecureshop.WebViewActivity", untrusted_intent_source: true },
      { observation_id: "obs_2", type: "webview_url_load", method_id: "sm_002", affected_component: "com.insecureshop.WebView2Activity", untrusted_intent_source: true },
    ],
  };
}

test("probe triggers derive from manifest and static intent sources", () => {
  const plan = buildProbePlan("run_unit", staticFixture());
  assert.equal(plan.probes.length, 2);
  assert.equal(plan.probes[0].trigger.type, "deeplink");
  assert.ok(plan.probes[0].trigger.value.startsWith("insecureshop://com.insecureshop/web?url="));
  assert.deepEqual(plan.probes[0].trigger.allowed_schemes, ["insecureshop"]);
  assert.equal(plan.probes[1].trigger.type, "intent");
  assert.deepEqual(plan.probes[1].trigger.allowed_actions, ["com.insecureshop.action.WEBVIEW"]);
  assert.equal(plan.probes[1].trigger.string_extras.url.includes("example.com"), true);
  assert.deepEqual(plan.probes[0].static_evidence_refs, ["sm_001", "obs_1"]);
});

test("no hook hit is not a safety proof", () => {
  const base = { observation: {}, probe: {}, result: { status: "REACHED", trigger_status: "success", hook_status: "installed" }, urlHit: null };
  assert.equal(untrustedUrlStatus(base), "NOT_REACHED");
  assert.equal(untrustedUrlStatus({ ...base, result: { status: "BLOCKED", trigger_status: "blocked" } }), "BLOCKED");
  assert.equal(untrustedUrlStatus({ ...base, urlHit: { method: "loadUrl" } }), "VULNERABLE");
  assert.equal(untrustedUrlStatus({ ...base, observation: { strict_validation_confirmed: true }, probe: { coverage_complete: true } }), "NOT_VULNERABLE");
});

test("confirmed URL finding references the actual hook hit without nested evidence arrays", () => {
  const staticResult = staticFixture();
  staticResult.methods = [staticResult.methods[0]];
  staticResult.observations = [staticResult.observations[0]];
  const plan = buildProbePlan("run_unit", staticResult);
  plan.probes = [plan.probes[0]];
  const hit = { type: "hook_invocation", payload: { method: "android.webkit.WebView.loadUrl", args: [plan.probes[0].canary_url] } };
  const result = { probe_id: "probe_001", artifact_path: "runtime/probes/probe_001.json", hook_hits: [hit], trigger_status: "success", hook_status: "installed", status: "REACHED", limitations: [] };
  const findings = validateFindings(staticResult, plan, [result]);
  assert.equal(findings[0].status, "VULNERABLE");
  assert.equal(findings[0].dynamic_evidence[0].kind, "frida_hook_hit");
  assert.equal(findings[0].dynamic_evidence[0].pointer, "hook_hits[0]");
});

test("canary matching accepts URL normalization but ignores install status messages", () => {
  const staticResult = staticFixture();
  staticResult.methods = [staticResult.methods[0]];
  staticResult.observations = [staticResult.observations[0]];
  const plan = buildProbePlan("run_unit", staticResult);
  plan.probes = [plan.probes[0]];
  const normalized = plan.probes[0].canary_url.split("&probe_id=")[0];
  const hit = { type: "hook_invocation", payload: { method: "android.webkit.WebView.loadUrl", args: [normalized] } };
  const installOnly = { type: "hook_status", payload: { method: "android.webkit.WebView.loadUrl", status: "hook_installed" } };
  const result = { probe_id: "probe_001", artifact_path: "runtime/probes/probe_001.json", hook_hits: [installOnly, hit], trigger_status: "success", hook_status: "installed", status: "REACHED", limitations: [] };
  const findings = validateFindings(staticResult, plan, [result]);
  assert.equal(findings[0].status, "VULNERABLE");
  assert.equal(findings[0].dynamic_evidence[0].pointer, "hook_hits[1]");
});

test("hook templates reject unreviewed arbitrary methods", () => {
  assert.throws(() => verifyTemplate({ template_id: "webview_load_url", method: "com.example.Evil.run" }));
  assert.throws(() => verifyTemplate({ template_id: "not_registered", method: "x.y.z" }));
});

test("Frida messages are extracted from the actual nested result shape", () => {
  const hits = [{ type: "send", payload: { method: "loadUrl" } }];
  assert.deepEqual(messagesFrom({ result: { messages: hits } }), hits);
  assert.deepEqual(messagesFrom({ result: { messages: [] } }), []);
});
