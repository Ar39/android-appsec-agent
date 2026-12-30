import test from "node:test";
import assert from "node:assert/strict";
import { materializeProbePlan } from "../extensions/android-appsec/planning.js";
import { validateEvidence } from "../extensions/android-appsec/evidence-validator.js";
import { dynamicStatusFor, probeDynamicStatuses } from "../extensions/android-appsec/finding-analyzer.js";
import { analyzeIntentRedirections } from "../extensions/android-appsec/intent-redirection.js";
import { renderReport } from "../extensions/android-appsec/report.js";
import { plannerOutputFixture, staticFixture, manifestFixture, resultFixture, invocationFixture, sourceInvocationFixture } from "./fixtures.js";

function planFixture() {
  return materializeProbePlan(plannerOutputFixture(), { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult: staticFixture() });
}
function correlatedValidation(plan, hits) {
  const probe = plan.probes[0];
  const events = hits || [invocationFixture(probe, [probe.canary_url]), sourceInvocationFixture(probe)];
  return validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, events)], packageName: "com.insecureshop" });
}

test("root_method_signature never falls back to ordinary method_signature", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const hits = [invocationFixture(probe, [probe.canary_url]), sourceInvocationFixture(probe)];
  for (const hit of hits) {
    hit.payload.invocation_context.method_signature = hit.payload.method;
    delete hit.payload.invocation_context.root_method_signature;
  }
  assert.equal(correlatedValidation(plan, hits).probes[0].source_sink_correlation.status, "INVOCATION_CONTEXT_UNAVAILABLE");
  for (const hit of hits) hit.payload.invocation_context.root_method_signature = "com.insecureshop.WebViewActivity.onCreate";
  assert.equal(correlatedValidation(plan, hits).probes[0].source_sink_correlation.status, "CONFIRMED");
  for (const hit of hits) hit.payload.invocation_context.method_signature = hit.payload.method;
  assert.equal(correlatedValidation(plan, hits).probes[0].source_sink_correlation.status, "CONFIRMED");
  for (const hit of hits) delete hit.payload.invocation_context.root_invocation_id;
  assert.equal(correlatedValidation(plan, hits).probes[0].source_sink_correlation.status, "INVOCATION_CONTEXT_UNAVAILABLE");
  for (const hit of hits) delete hit.payload.invocation_context.root_method_signature;
  assert.equal(correlatedValidation(plan, hits).probes[0].source_sink_correlation.status, "INVOCATION_CONTEXT_UNAVAILABLE");
});

function probeState(coverage, execution, probeId = "probe") {
  return {
    probe_id: probeId,
    facts: {
      full_path_reached: coverage === "FULL_PATH_REACHED",
      source_reached: ["SOURCE_REACHED", "SOURCE_AND_SINK_REACHED", "FULL_PATH_REACHED"].includes(coverage),
      sink_reached: ["SINK_REACHED", "SOURCE_AND_SINK_REACHED", "FULL_PATH_REACHED"].includes(coverage),
      execution_blocked: execution === "BLOCKED",
      trigger_success: execution !== "FAILED",
    },
  };
}

test("execution and coverage states are independently preserved", () => {
  const completed = probeDynamicStatuses([probeState("FULL_PATH_REACHED", "COMPLETED")])[0];
  assert.equal(completed.coverage_status, "FULL_PATH_REACHED");
  assert.equal(completed.execution_status, "COMPLETED");
  const blocked = probeDynamicStatuses([probeState("FULL_PATH_REACHED", "BLOCKED")])[0];
  assert.equal(blocked.status, "PARTIAL_REACHED");
  assert.equal(blocked.coverage_status, "FULL_PATH_REACHED");
  assert.equal(blocked.execution_status, "BLOCKED");
  assert.equal(blocked.full_path_reached, true);
  assert.equal(probeDynamicStatuses([probeState("SOURCE_REACHED", "BLOCKED")])[0].coverage_status, "SOURCE_REACHED");
  assert.equal(probeDynamicStatuses([probeState("SINK_REACHED", "BLOCKED")])[0].coverage_status, "SINK_REACHED");
  assert.equal(probeDynamicStatuses([probeState("NOT_REACHED", "BLOCKED")])[0].execution_status, "BLOCKED");
  assert.equal(probeDynamicStatuses([probeState("NOT_REACHED", "COMPLETED")])[0].status, "NOT_REACHED");
  assert.equal(probeDynamicStatuses([{ probe_id: "missing", error: "Missing probe result", facts: {} }])[0].execution_status, "NOT_RUN");
});

test("multi-Probe aggregation preserves each coverage and execution state", () => {
  const probes = [
    probeState("FULL_PATH_REACHED", "COMPLETED", "A"),
    probeState("NOT_REACHED", "BLOCKED", "B"),
    probeState("SOURCE_REACHED", "COMPLETED", "C"),
  ];
  assert.equal(dynamicStatusFor(probes), "PARTIAL_REACHED");
  const details = probeDynamicStatuses(probes);
  assert.deepEqual(details.map((probe) => [probe.probe_id, probe.coverage_status, probe.execution_status]), [
    ["A", "FULL_PATH_REACHED", "COMPLETED"],
    ["B", "NOT_REACHED", "BLOCKED"],
    ["C", "SOURCE_REACHED", "COMPLETED"],
  ]);
  const manifest = manifestFixture();
  const finding = { finding_id: "finding_001", title: "coverage", vulnerability_type: "test", status: "INCONCLUSIVE", severity: "LOW", confidence: "LOW", affected_component: "x", description: "x", attack_path: "x", static_evidence: [], dynamic_evidence: [], counter_evidence: [], coverage_conditions: [], verification_steps: [], limitations: [], missing_evidence: [], probe_dynamic_status: details };
  const report = renderReport(manifest, { probes: [] }, [], [finding]);
  assert.ok(report.includes("A=FULL_PATH_REACHED/COMPLETED"));
  assert.ok(report.includes("B=NOT_REACHED/BLOCKED"));
});

function validFlow() {
  return [
    { offset: 0, opcode: "const-string", operands: 'v1, "extra_intent"' },
    { offset: 4, opcode: "invoke-virtual", operands: "v2, v1, Landroid/content/Intent;->getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;" },
    { offset: 8, opcode: "move-result-object", operands: "v0" },
    { offset: 10, opcode: "if-eqz", operands: "v0, +009h" },
    { offset: 12, opcode: "invoke-virtual", operands: "v3, v0, Lcom/insecureshop/WebView2Activity;->startActivity(Landroid/content/Intent;)V" },
    { offset: 14, opcode: "return-void", operands: "" },
    { offset: 28, opcode: "return-void", operands: "" },
  ];
}

test("continuous data flow with correct Null Guard direction is VERIFIED", () => {
  const [relation] = analyzeIntentRedirections(validFlow());
  assert.equal(relation.verified, true);
  assert.equal(relation.evidence_status, "VERIFIED");
  assert.equal(relation.null_guard_offset, 10);
});

test("if-eqz/if-nez bypass or wrong Null Guard direction fails closed", () => {
  const wrong = validFlow();
  wrong[3].opcode = "if-nez";
  assert.equal(analyzeIntentRedirections(wrong)[0].uncertainty_reason, "NULL_GUARD_DIRECTION");
  const bothStart = validFlow();
  bothStart[3].operands = "v0, +001h";
  assert.equal(analyzeIntentRedirections(bothStart)[0].uncertainty_reason, "NULL_GUARD_DIRECTION");
});

test("all Dalvik conditional families are parsed and bypasses are rejected", () => {
  for (const opcode of ["if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le"]) {
    const flow = validFlow();
    flow[3].opcode = opcode;
    flow[3].operands = "v1, v2, +009h";
    const [relation] = analyzeIntentRedirections(flow);
    assert.equal(relation.verified, false, opcode);
    assert.equal(relation.uncertainty_reason, "BRANCH_BYPASSES_DATA_FLOW", opcode);
    assert.equal(relation.evidence[relation.evidence.length - 1].offset, 12, opcode);
  }
});

test("overwrite, unresolved target and unsupported control flow fail closed", () => {
  const overwrite = validFlow();
  overwrite[3] = { offset: 10, opcode: "new-instance", operands: "v0, Landroid/content/Intent;" };
  assert.equal(analyzeIntentRedirections(overwrite)[0].uncertainty_reason, "REGISTER_OVERWRITTEN");
  const unresolved = validFlow();
  unresolved[3].operands = "v0, +099h";
  assert.equal(analyzeIntentRedirections(unresolved)[0].uncertainty_reason, "BRANCH_TARGET_UNRESOLVED");
  const unsupported = validFlow();
  unsupported[3].opcode = "packed-switch";
  assert.equal(analyzeIntentRedirections(unsupported)[0].uncertainty_reason, "UNSUPPORTED_CONTROL_FLOW");
});

test("no branch and no overwrite remains VERIFIED", () => {
  const flow = validFlow().filter((instruction) => instruction.offset !== 10);
  assert.equal(analyzeIntentRedirections(flow)[0].verified, true);
});
