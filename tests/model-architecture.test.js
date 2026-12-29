import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ArtifactStore } from "../extensions/android-appsec/artifacts.js";
import { planWithModel, materializeSupplemental } from "../extensions/android-appsec/model-planner.js";
import { materializeProbePlan } from "../extensions/android-appsec/planning.js";
import { analyzeFindingsWithModel } from "../extensions/android-appsec/finding-analyzer.js";
import { validateEvidence } from "../extensions/android-appsec/evidence-validator.js";
import { hookTemplates, getHookTemplate } from "../extensions/android-appsec/template-registry.js";
import { assertSchema, loadSchemaRegistry } from "../extensions/android-appsec/schema.js";
import { canonicalMcpToolName, resolveMcpToolName } from "../extensions/android-appsec/mcp.js";
import { plannerOutputFixture, staticFixture, manifestFixture, resultFixture, invocationFixture, sourceInvocationFixture } from "./fixtures.js";

const skill = "Test WebView methodology";
function storeFixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appsec-model-test-"));
  const store = ArtifactStore.create(root);
  store.initializeManifest({ package: "com.insecureshop", apk_path: "/tmp/InsecureShop.apk", apk_sha256: "a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd" }, { serial: "device" });
  return { root, store };
}
function modelFixture(output, calls = []) {
  return {
    model: { id: "unit-model", provider: "unit" },
    modelRegistry: {
      async complete(_model, context) {
        calls.push(context);
        const text = typeof output === "string" ? output : JSON.stringify(output);
        return { stopReason: "stop", content: [{ type: "text", text }] };
      },
    },
  };
}
function planFixture() {
  return materializeProbePlan(plannerOutputFixture(), { runId: "run_unit", targetApk: "/tmp/InsecureShop.apk", packageName: "com.insecureshop", staticResult: staticFixture() });
}
function validValidation(plan = planFixture()) {
  const probe = plan.probes[0];
  return validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [invocationFixture(probe, [probe.canary_url]), sourceInvocationFixture(probe)])], packageName: "com.insecureshop" });
}
function analysisOutput(status = "VULNERABLE", overrides = {}) {
  return {
    findings: [{
      finding_candidate_id: "candidate_url",
      vulnerability_type: "untrusted_webview_url",
      title: "test finding",
      severity: "HIGH", confidence: "HIGH",
      affected_component: "com.insecureshop.WebViewActivity",
      description: "model analysis",
      attack_path: "DeepLink -> loadUrl",
      status,
      static_evidence: [{ evidence_id: "static_sm_001", summary: "ASC" }],
      dynamic_evidence: [{ evidence_id: "dynamic_probe_001_0", summary: "Frida" }],
      counter_evidence: [], coverage_conditions: [],
      verification_steps: ["verify"], limitations: [], missing_evidence: [],
      ...overrides,
    }],
    supplemental_probes: [], analysis_limitations: [],
  };
}

test("Planner genuinely calls the active Pi model and materializes its JSON", async () => {
  const { root, store } = storeFixture();
  const calls = [];
  try {
    const ctx = modelFixture(plannerOutputFixture(), calls);
    const plan = await planWithModel({ ctx, store, signal: new AbortController().signal, skill, templateDocument: { templates: hookTemplates }, staticResult: staticFixture(), manifest: manifestFixture(), targetApk: "/tmp/InsecureShop.apk" });
    assert.equal(calls.length, 1);
    assert.ok(calls[0].messages[0].content[0].text.includes("method_references"));
    assert.equal(plan.probes[0].template_id, "H03_URL_LOAD");
    assert.ok(store.readJson("plans/model_planner_round_0.json").response.content);
    assert.equal(store.readJson("manifest.json").tools.model.status, "called");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("Planner fails safely when model is unavailable or JSON is invalid", async () => {
  const { root, store } = storeFixture();
  try {
    await assert.rejects(planWithModel({ ctx: {}, store, signal: new AbortController().signal, skill, templateDocument: { templates: hookTemplates }, staticResult: staticFixture(), manifest: manifestFixture(), targetApk: "/tmp/InsecureShop.apk" }), (error) => error.code === "MODEL_UNAVAILABLE");
    await assert.rejects(planWithModel({ ctx: modelFixture("not-json"), store, signal: new AbortController().signal, skill, templateDocument: { templates: hookTemplates }, staticResult: staticFixture(), manifest: manifestFixture(), targetApk: "/tmp/InsecureShop.apk" }), (error) => error.code === "MODEL_INVALID_JSON");
    assert.ok(store.readJson("plans/model_planner_round_0.json").response);
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("Planner rejects invalid template methods and unknown evidence references", () => {
  const output = plannerOutputFixture();
  output.probes[0].template_parameters.methods = ["com.example.Evil.run"];
  assert.throws(() => materializeProbePlan(output, { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult: staticFixture() }), /does not allow method/);
  const badRef = plannerOutputFixture();
  badRef.probes[0].static_evidence_refs = ["sm_999"];
  assert.throws(() => materializeProbePlan(badRef, { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult: staticFixture() }), /Unknown probe static evidence ref/);
});

test("Finding Analyzer confirms only a cited strict Canary attack path", async () => {
  const { root, store } = storeFixture();
  try {
    const result = await analyzeFindingsWithModel({ ctx: modelFixture(analysisOutput()), store, signal: new AbortController().signal, skill, plan: planFixture(), validation: validValidation(), round: 0, allowSupplemental: false });
    assert.equal(result.findings[0].status, "VULNERABLE");
    assert.equal(result.findings[0].dynamic_evidence[0].pointer, "hook_hits[0]");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("ordinary loadUrl and mismatched Canary cannot be confirmed as external URL vulnerabilities", async () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  for (const args of [["https://example.com/ordinary"], [probe.canary_url.split("&nonce=")[0]]]) {
    const { root, store } = storeFixture();
    try {
      const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [invocationFixture(probe, args)])], packageName: "com.insecureshop" });
      const result = await analyzeFindingsWithModel({ ctx: modelFixture(analysisOutput()), store, signal: new AbortController().signal, skill, plan, validation, round: 0, allowSupplemental: false });
      assert.equal(result.findings[0].status, "INCONCLUSIVE");
    } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
  }
});

test("external URL without any Canary is downgraded even if model requests VULNERABLE", async () => {
  const output = plannerOutputFixture();
  output.probes[0].canary_profile = "NONE";
  output.probes[0].trigger.value = "insecureshop://com.insecureshop/web?url=https%3A%2F%2Fexample.com";
  const plan = materializeProbePlan(output, { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult: staticFixture() });
  const probe = plan.probes[0];
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [invocationFixture(probe, ["https://example.com/"])])], packageName: "com.insecureshop" });
  const { root, store } = storeFixture();
  try {
    const result = await analyzeFindingsWithModel({ ctx: modelFixture(analysisOutput()), store, signal: new AbortController().signal, skill, plan, validation, round: 0, allowSupplemental: false });
    assert.equal(result.findings[0].status, "INCONCLUSIVE");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("Finding Analyzer preserves BLOCKED and NOT_REACHED but downgrades conflicting evidence", async () => {
  for (const status of ["BLOCKED", "NOT_REACHED", "INCONCLUSIVE"]) {
    const { root, store } = storeFixture();
    try {
      const result = await analyzeFindingsWithModel({ ctx: modelFixture(analysisOutput(status)), store, signal: new AbortController().signal, skill, plan: planFixture(), validation: validValidation(), round: 0, allowSupplemental: false });
      assert.equal(result.findings[0].status, status);
    } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
  }
  const plan = planFixture();
  const probe = plan.probes[0];
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [invocationFixture(probe, [probe.canary_url])], { frida_pid: 999 })], packageName: "com.insecureshop" });
  const { root, store } = storeFixture();
  try {
    const result = await analyzeFindingsWithModel({ ctx: modelFixture(analysisOutput("VULNERABLE", { dynamic_evidence: [] })), store, signal: new AbortController().signal, skill, plan, validation, round: 0, allowSupplemental: false });
    assert.equal(result.findings[0].status, "INCONCLUSIVE");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("NOT_VULNERABLE requires counter evidence and explicit complete coverage", async () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [invocationFixture(probe, [probe.canary_url.split("&nonce=")[0]])])], packageName: "com.insecureshop" });
  validation.coverage_complete = true;
  const output = analysisOutput("NOT_VULNERABLE", {
    dynamic_evidence: [],
    counter_evidence: [{ evidence_id: "counter_probe_001_canary_mismatch", summary: "counter" }],
    coverage_conditions: ["all attacker controlled branches rejected"],
  });
  const { root, store } = storeFixture();
  try {
    const result = await analyzeFindingsWithModel({ ctx: modelFixture(output), store, signal: new AbortController().signal, skill, plan, validation, round: 0, allowSupplemental: false });
    assert.equal(result.findings[0].status, "NOT_VULNERABLE");
    validation.coverage_complete = false;
    const second = await analyzeFindingsWithModel({ ctx: modelFixture(output), store, signal: new AbortController().signal, skill, plan, validation, round: 0, allowSupplemental: false });
    assert.equal(second.findings[0].status, "INCONCLUSIVE");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("Finding Analyzer accepts purposeful supplemental probes and materializes one bounded round", async () => {
  const output = analysisOutput();
  output.supplemental_probes = [{
    finding_candidate_id: "candidate_url", attack_surface: "client registration", source: "DeepLink", sink: "WebViewClient", attack_path: "DeepLink -> client", preconditions: [], static_evidence_refs: ["sm_004"],
    template_id: "H06_WEBVIEW_CLIENT", template_parameters: { methods: ["android.webkit.WebView.setWebViewClient(android.webkit.WebViewClient)"] }, canary_profile: "NONE",
    trigger: { type: "activity", activity: "com.insecureshop.WebViewActivity" }, expected_evidence: ["registration"], success_criteria: ["client observed"], coverage_limitations: ["one client"],
    purpose: "confirm client", missing_evidence: "runtime registration", success_meaning: "registration confirmed", failure_meaning: "still inconclusive",
  }];
  const { root, store } = storeFixture();
  try {
    const plan = planFixture();
    const analysis = await analyzeFindingsWithModel({ ctx: modelFixture(output), store, signal: new AbortController().signal, skill, plan, validation: validValidation(plan), round: 0, allowSupplemental: true });
    assert.equal(analysis.supplementalProbes.length, 1);
    const supplemental = materializeSupplemental(plan, analysis.supplementalProbes, staticFixture(), "/tmp/InsecureShop.apk", 1);
    assert.equal(supplemental.probes[0].probe_id, "probe_s1_001");
    assert.equal(supplemental.probes[0].purpose, "confirm client");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("all eight Hook Template schemas are valid and unsupported IDs are rejected", () => {
  const schemas = loadSchemaRegistry();
  assert.equal(hookTemplates.length, 8);
  assertSchema({ template_schema_version: 1, templates: hookTemplates }, "hook-templates.schema.json", schemas);
  for (const template of hookTemplates) {
    assert.ok(template.id);
    assert.ok(template.safety_constraints.includes("read_only"));
  }
  assert.throws(() => getHookTemplate("H09_ARBITRARY"), /Unsupported/);
});

test("production and harness MCP names resolve from the same actual registration registry", () => {
  const tools = [{ name: "mcp__asc_mcp__load_artifact" }, { name: "mcp__frida_mobile_mcp__hook_method" }];
  assert.equal(canonicalMcpToolName("asc", "load_artifact"), tools[0].name);
  assert.equal(resolveMcpToolName("asc", "load_artifact", tools), tools[0].name);
  assert.equal(resolveMcpToolName("frida", "hook_method", tools), tools[1].name);
  assert.throws(() => resolveMcpToolName("frida", "execute_script", tools), /not registered/);
});

test("SSL Finding requires exact proceed method evidence and registration", async () => {
  const base = plannerOutputFixture();
  base.candidates = [{
    finding_candidate_id: "candidate_ssl", vulnerability_type: "webview_ssl_error_bypass", affected_component: "com.insecureshop.util.CustomWebViewClient",
    entry_component: "com.insecureshop.WebViewActivity", external_attack_claimed: true, source: "invalid TLS URL", sink: "SslErrorHandler.proceed",
    attack_path: "URL -> onReceivedSslError -> proceed", preconditions: ["client registered"], static_evidence_refs: ["sm_003", "sm_004"], manifest_reachability: "PUBLIC",
  }];
  base.probes = [];
  const staticResult = staticFixture();
  const plan = materializeProbePlan(base, { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult });
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult, plan, probeResults: [], packageName: "com.insecureshop" });
  const output = analysisOutput("VULNERABLE", {
    finding_candidate_id: "candidate_ssl", vulnerability_type: "webview_ssl_error_bypass", affected_component: "com.insecureshop.util.CustomWebViewClient",
    static_evidence: [{ evidence_id: "static_sm_003", summary: "proceed" }, { evidence_id: "static_sm_004", summary: "registration" }], dynamic_evidence: [],
  });
  const { root, store } = storeFixture();
  try {
    const confirmed = await analyzeFindingsWithModel({ ctx: modelFixture(output), store, signal: new AbortController().signal, skill, plan, validation, round: 0, allowSupplemental: false });
    assert.equal(confirmed.findings[0].status, "VULNERABLE");
    output.findings[0].static_evidence = [{ evidence_id: "static_sm_003", summary: "isolated proceed" }];
    const missingRegistration = await analyzeFindingsWithModel({ ctx: modelFixture(output), store, signal: new AbortController().signal, skill, plan, validation, round: 0, allowSupplemental: false });
    assert.equal(missingRegistration.findings[0].status, "INCONCLUSIVE");
    output.findings[0].static_evidence = [{ evidence_id: "static_sm_003", summary: "proceed" }, { evidence_id: "static_sm_004", summary: "registration" }];
    staticResult.methods[2].ssl_control_flow.unresolved_helper_calls = [{ operands: "Lcom/example/Trust;->isTrusted()Z" }];
    const helperValidation = validateEvidence({ manifest: manifestFixture(), staticResult, plan, probeResults: [], packageName: "com.insecureshop" });
    const unresolvedHelper = await analyzeFindingsWithModel({ ctx: modelFixture(output), store, signal: new AbortController().signal, skill, plan, validation: helperValidation, round: 0, allowSupplemental: false });
    assert.equal(unresolvedHelper.findings[0].status, "INCONCLUSIVE");
    staticResult.methods[2].ssl_control_flow.unresolved_helper_calls = [];
    staticResult.methods[3].client_registrations[0].client_class = "com.other.WebViewClient";
    const wrongClientValidation = validateEvidence({ manifest: manifestFixture(), staticResult, plan, probeResults: [], packageName: "com.insecureshop" });
    const wrongClient = await analyzeFindingsWithModel({ ctx: modelFixture(output), store, signal: new AbortController().signal, skill, plan, validation: wrongClientValidation, round: 0, allowSupplemental: false });
    assert.equal(wrongClient.findings[0].status, "INCONCLUSIVE");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("Finding Analyzer rejects fabricated evidence IDs and invalid model output", async () => {
  const { root, store } = storeFixture();
  try {
    const fabricated = analysisOutput();
    fabricated.findings[0].dynamic_evidence = [{ evidence_id: "dynamic_probe_001_999", summary: "fake" }];
    await assert.rejects(analyzeFindingsWithModel({ ctx: modelFixture(fabricated), store, signal: new AbortController().signal, skill, plan: planFixture(), validation: validValidation(), round: 0, allowSupplemental: false }), /Unknown or invalid evidence_id/);
    const invalid = analysisOutput();
    invalid.findings[0].unexpected = true;
    await assert.rejects(analyzeFindingsWithModel({ ctx: modelFixture(invalid), store, signal: new AbortController().signal, skill, plan: planFixture(), validation: validValidation(), round: 0, allowSupplemental: false }), /additional property/);
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("static-only external URL candidate cannot bypass the Canary requirement", async () => {
  const output = plannerOutputFixture();
  output.probes = [];
  const plan = materializeProbePlan(output, { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult: staticFixture() });
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [], packageName: "com.insecureshop" });
  const model = analysisOutput("VULNERABLE", { dynamic_evidence: [] });
  const { root, store } = storeFixture();
  try {
    const result = await analyzeFindingsWithModel({ ctx: modelFixture(model), store, signal: new AbortController().signal, skill, plan, validation, round: 0, allowSupplemental: false });
    assert.equal(result.findings[0].status, "INCONCLUSIVE");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("Canary text in backtrace without an exact argument does not match", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const hit = invocationFixture(probe, ["https://example.com/ordinary"]);
  hit.payload.backtrace = [probe.canary_url];
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, [hit])], packageName: "com.insecureshop" });
  assert.equal(validation.probes[0].canary.status, "NOT_OBSERVED");
});
