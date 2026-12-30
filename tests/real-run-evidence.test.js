import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { materializeProbePlan } from "../extensions/android-appsec/planning.js";
import { validateEvidence } from "../extensions/android-appsec/evidence-validator.js";
import { analyzeFindingsWithModel } from "../extensions/android-appsec/finding-analyzer.js";
import { analyzeIntentRedirections } from "../extensions/android-appsec/intent-redirection.js";
import { renderReport } from "../extensions/android-appsec/report.js";
import { ArtifactStore } from "../extensions/android-appsec/artifacts.js";
import { plannerOutputFixture, staticFixture, manifestFixture, resultFixture, invocationFixture, sourceInvocationFixture } from "./fixtures.js";

function planFixture() {
  return materializeProbePlan(plannerOutputFixture(), { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult: staticFixture() });
}
function storeFixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "real-run-evidence-"));
  const store = ArtifactStore.create(root);
  store.initializeManifest(manifestFixture().target, manifestFixture().device);
  return { root, store };
}
function model(output) {
  return { model: { id: "unit", provider: "unit" }, modelRegistry: { async complete() { return { stopReason: "stop", content: [{ type: "text", text: JSON.stringify(output) }] }; } } };
}
function addHighLevelSource(plan, { withContext = true } = {}) {
  const probe = plan.probes[0];
  probe.hook_targets.push({ template_id: "H04_URL_SOURCE", method: "android.content.Intent.getData()", event_role: "source", required: false, capture: { log_args: true, log_retval: true, log_backtrace: true } });
  const sink = invocationFixture(probe, [probe.canary_url]);
  const high = sourceInvocationFixture(probe, `insecureshop://com.insecureshop/web?url=${encodeURIComponent(probe.canary_url)}`, 1);
  high.payload.method = "android.content.Intent.getData()";
  high.payload.invocation_context.root_invocation_id = "high-level-other";
  const exact = sourceInvocationFixture(probe, probe.canary_url, 2);
  if (!withContext) {
    delete high.payload.invocation_context;
    delete exact.payload.invocation_context;
    delete sink.payload.invocation_context;
  }
  return { probe, hits: [high, exact, sink] };
}

test("multiple Source candidates prefer the exact Uri return over high-level Intent data", () => {
  const plan = planFixture();
  const { probe, hits } = addHighLevelSource(plan);
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, hits)], packageName: "com.insecureshop" });
  const correlation = validation.probes[0].source_sink_correlation;
  assert.equal(correlation.status, "CONFIRMED");
  assert.equal(correlation.source_event_id, "dynamic_probe_001_1");
  assert.equal(correlation.evidence_levels.exact_value_match, true);
  assert.equal(correlation.evidence_levels.context_association, true);
  assert.equal(correlation.evidence_levels.static_dataflow_support, true);
  assert.equal(correlation.evidence_levels.invocation_association, true);
});

test("an exact Source without root context is not hidden by a non-matching high-level Source", () => {
  const plan = planFixture();
  const { probe, hits } = addHighLevelSource(plan, { withContext: false });
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, hits)], packageName: "com.insecureshop" });
  const correlation = validation.probes[0].source_sink_correlation;
  assert.equal(correlation.status, "INVOCATION_CONTEXT_UNAVAILABLE");
  assert.notEqual(correlation.status, "CANARY_MISMATCH");
  assert.equal(correlation.evidence_levels.exact_value_match, true);
  assert.equal(correlation.evidence_levels.invocation_association, false);
  assert.equal(correlation.invocation_id, undefined);
});

function sslPlanAndValidation({ dynamic = true, mutate } = {}) {
  const output = plannerOutputFixture();
  output.candidates = [{ finding_candidate_id: "candidate_ssl", vulnerability_type: "webview_ssl_error_bypass", affected_component: "CustomWebViewClient.onReceivedSslError / WebViewActivity WebView", entry_component: "com.insecureshop.WebViewActivity", external_attack_claimed: true, source: "invalid HTTPS URL", sink: "proceed", attack_path: "WebView -> client -> callback -> proceed", preconditions: ["handler non-null"], static_evidence_refs: ["sm_003", "sm_004"], manifest_reachability: "PUBLIC" }];
  output.probes = dynamic ? [{ finding_candidate_id: "candidate_ssl", attack_surface: "SSL", source: "invalid TLS", sink: "proceed", attack_path: "SSL", preconditions: [], static_evidence_refs: ["sm_003"], template_id: "H05_SSL_ERROR", template_parameters: { methods: ["android.webkit.SslErrorHandler.proceed()"], static_method_refs: ["sm_003"] }, canary_profile: "NONE", trigger: { type: "activity", activity: "com.insecureshop.WebViewActivity" }, expected_evidence: ["SSL callback"], success_criteria: ["callback reached"], coverage_limitations: ["dynamic not reached"] }] : [];
  const staticResult = staticFixture();
  mutate?.(staticResult);
  const plan = materializeProbePlan(output, { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult });
  const results = dynamic ? [resultFixture(plan.probes[0], [])] : [];
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult, plan, probeResults: results, packageName: "com.insecureshop" });
  return { plan, validation };
}
function sslOutput(status = "VULNERABLE") {
  return { findings: [{ finding_candidate_id: "candidate_ssl", vulnerability_type: "webview_ssl_error_bypass", title: "SSL", severity: "HIGH", confidence: "HIGH", affected_component: "CustomWebViewClient.onReceivedSslError / WebViewActivity WebView", description: "test", attack_path: "chain", status, static_evidence: [{ evidence_id: "static_sm_003", summary: "proceed" }, { evidence_id: "static_sm_004", summary: "registration" }], dynamic_evidence: [], counter_evidence: [], coverage_conditions: [], verification_steps: [], limitations: [], missing_evidence: [] }], supplemental_probes: [], analysis_limitations: [] };
}

test("complete static SSL chain confirms independently with dynamic NOT_REACHED", async () => {
  const { plan, validation } = sslPlanAndValidation();
  const { root, store } = storeFixture();
  try {
    const result = await analyzeFindingsWithModel({ ctx: model(sslOutput("INCONCLUSIVE")), store, signal: new AbortController().signal, skill: "SSL", plan, validation, round: 0, allowSupplemental: false });
    const finding = result.findings[0];
    assert.equal(finding.status, "VULNERABLE");
    assert.equal(finding.finding_status, "VULNERABLE");
    assert.equal(finding.static_status, "CONFIRMED");
    assert.equal(finding.dynamic_status, "NOT_REACHED");
    assert.equal(finding.confirmation_basis, "STATIC_INDEPENDENT");
    assert.equal(finding.proceed_scope, "ALL_CALLBACK_PATHS");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("missing client registration or cancel handling cannot independently confirm SSL", async () => {
  for (const mutate of [
    (staticResult) => { staticResult.methods[3].client_registrations = []; },
    (staticResult) => { staticResult.methods[2].ssl_control_flow = { state: "CANCEL_ONLY", cancel_offsets: [8] }; },
  ]) {
    const { plan, validation } = sslPlanAndValidation({ mutate });
    const { root, store } = storeFixture();
    try {
      const result = await analyzeFindingsWithModel({ ctx: model(sslOutput()), store, signal: new AbortController().signal, skill: "SSL", plan, validation, round: 0, allowSupplemental: false });
      assert.equal(result.findings[0].status, "INCONCLUSIVE");
      assert.equal(result.findings[0].static_status, "INCONCLUSIVE");
    } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
  }
});

test("null-guarded proceed is scoped to valid non-null handlers, not every callback path", async () => {
  const { plan, validation } = sslPlanAndValidation({ mutate: (staticResult) => {
    staticResult.methods[2].ssl_control_flow.null_guard_only = true;
    staticResult.methods[2].ssl_control_flow.null_guard_direction_verified = true;
  } });
  const { root, store } = storeFixture();
  try {
    const result = await analyzeFindingsWithModel({ ctx: model(sslOutput()), store, signal: new AbortController().signal, skill: "SSL", plan, validation, round: 0, allowSupplemental: false });
    assert.equal(result.findings[0].proceed_scope, "VALID_NON_NULL_HANDLER");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("DEX getParcelableExtra → startActivity is preserved with raw evidence and no fake target", () => {
  const descriptor = "Landroid/content/Intent;";
  const instructions = [
    { offset: 0, opcode: "const-string", operands: 'v1, "extra_intent"' },
    { offset: 4, opcode: "invoke-virtual", operands: `v2, v1, ${descriptor}->getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;` },
    { offset: 8, opcode: "move-result-object", operands: "v0" },
    { offset: 10, opcode: "if-eqz", operands: "v0, +005h" },
    { offset: 12, opcode: "invoke-virtual", operands: "v3, v0, Lcom/insecureshop/WebView2Activity;->startActivity(Landroid/content/Intent;)V" },
    { offset: 20, opcode: "return-void", operands: "" },
  ];
  const [relation] = analyzeIntentRedirections(instructions);
  assert.equal(relation.extra_key, "extra_intent");
  assert.equal(relation.verified, true);
  assert.equal(relation.intent_register, "v0");
  assert.equal(relation.target_component, null);
  assert.ok(relation.evidence.length >= 4);
});

test("Intent redirection evidence enters catalog and final report", () => {
  const plan = planFixture();
  const staticResult = staticFixture();
  staticResult.methods[0].intent_redirections = [{ extra_key: "extra_intent", source_offset: 4, start_offset: 12, verified: true, target_component: null }];
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult, plan, probeResults: [], packageName: "com.insecureshop" });
  const finding = { finding_id: "finding_001", title: "Intent redirection", vulnerability_type: "intent_redirection", status: "INCONCLUSIVE", severity: "LOW", confidence: "LOW", affected_component: "com.insecureshop.WebView2Activity", description: "test", attack_path: "extra_intent", static_evidence: [validation.evidence_catalog.static_sm_001], dynamic_evidence: [], verification_steps: [], limitations: [], counter_evidence: [], coverage_conditions: [], missing_evidence: [] };
  const report = renderReport(manifestFixture(), plan, [], [finding]);
  assert.ok(report.includes("extra_intent@offset 4"));
  assert.ok(report.includes("startActivity@offset 12"));
  assert.ok(report.includes("static/source1.json"));
});

test("report separates executed, trigger, hooks, target coverage and finding states", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  plan.probes.push({ ...probe, probe_id: "probe_003" });
  const reached = resultFixture(probe, [invocationFixture(probe, [probe.canary_url])], { status: "REACHED" });
  const notReached = { ...reached, probe_id: "probe_003", status: "NOT_REACHED", hook_hits: [] };
  const findings = [{ finding_id: "finding_001", title: "SSL", vulnerability_type: "ssl", status: "VULNERABLE", finding_status: "VULNERABLE", static_status: "CONFIRMED", dynamic_status: "NOT_REACHED", severity: "HIGH", confidence: "HIGH", affected_component: "client", description: "test", attack_path: "chain", static_evidence: [], dynamic_evidence: [], counter_evidence: [], coverage_conditions: [], verification_steps: [], limitations: [], missing_evidence: [] }];
  const report = renderReport(manifestFixture(), plan, [reached, notReached], findings);
  assert.ok(report.includes("已执行 Probes：2/2"));
  assert.ok(report.includes("Trigger 成功：2"));
  assert.ok(report.includes("目标路径到达：1"));
  assert.ok(report.includes("目标路径未到达：1"));
  assert.ok(report.includes("静态确认**: CONFIRMED"));
  assert.ok(report.includes("动态覆盖**: NOT_REACHED"));
  assert.ok(report.includes("| probe_003 | EXECUTED | success | installed | NOT_REACHED | NOT_REACHED |"));
});
