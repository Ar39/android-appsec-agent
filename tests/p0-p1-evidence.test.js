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
function validationWith(hits, plan = planFixture(), overrides = {}) {
  const probe = plan.probes[0];
  return validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [resultFixture(probe, hits, overrides)], packageName: "com.insecureshop" });
}
function sourceAndSink(plan) {
  const probe = plan.probes[0];
  return [invocationFixture(probe, [probe.canary_url]), sourceInvocationFixture(probe)];
}

test("local invocation_id without root_invocation_id is never promoted", () => {
  const plan = planFixture();
  const [sink, source] = sourceAndSink(plan);
  for (const hit of [sink, source]) {
    hit.payload.invocation_context.invocation_id = "local-event-1";
    delete hit.payload.invocation_context.root_invocation_id;
  }
  const correlation = validationWith([sink, source], plan).probes[0].source_sink_correlation;
  assert.equal(correlation.status, "INVOCATION_CONTEXT_UNAVAILABLE");
  assert.equal(correlation.invocation_id, undefined);
  assert.equal(correlation.evidence_levels.invocation_association, false);
  sink.payload.invocation_context.root_invocation_id = "real-root";
  source.payload.invocation_context.root_invocation_id = "real-root";
  const confirmed = validationWith([sink, source], plan).probes[0].source_sink_correlation;
  assert.equal(confirmed.status, "CONFIRMED");
  assert.equal(confirmed.invocation_id, "real-root");
  assert.notEqual(confirmed.invocation_id, "local-event-1");
  delete sink.payload.invocation_context.root_invocation_id;
  delete source.payload.invocation_context.root_invocation_id;
  assert.equal(validationWith([sink, source], plan).probes[0].source_sink_correlation.status, "INVOCATION_CONTEXT_UNAVAILABLE");
});

test("failure results preserve selected event IDs, values and reasons", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const source = sourceInvocationFixture(probe);
  const sink = invocationFixture(probe, ["https://fixed.example/"]);
  const failure = validationWith([sink, source], plan).probes[0].source_sink_correlation;
  assert.equal(failure.source_event_id, "dynamic_probe_001_1");
  assert.equal(failure.sink_event_id, "dynamic_probe_001_0");
  assert.equal(failure.source_value, probe.canary_url);
  assert.equal(failure.sink_value, "https://fixed.example/");
  assert.equal(failure.validation_failure_reason, "CANARY_MISMATCH");
  assert.ok(failure.association_reason.includes("dynamic_probe_001_1"));
  const success = validationWith(sourceAndSink(plan), plan).probes[0].source_sink_correlation;
  assert.equal(success.source_event_id, "dynamic_probe_001_1");
  assert.equal(success.sink_event_id, "dynamic_probe_001_0");
  assert.equal(success.source_value, probe.canary_url);
  assert.equal(success.sink_value, probe.canary_url);
  assert.equal(success.validation_failure_reason, null);
  assert.ok(success.association_reason.includes("root invocation"));
  const missing = validationWith([], plan).probes[0].source_sink_correlation;
  assert.equal(missing.source_event_id, null);
  assert.equal(missing.sink_event_id, null);
  assert.equal(missing.source_value, null);
  assert.equal(missing.sink_value, null);
});

test("source/sink/full_path coverage is independently computed", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const sinkOnly = validationWith([invocationFixture(probe, [probe.canary_url])], plan).probes[0].facts;
  assert.deepEqual([sinkOnly.source_reached, sinkOnly.sink_reached, sinkOnly.full_path_reached], [false, true, false]);
  const sourceOnly = validationWith([sourceInvocationFixture(probe)], plan).probes[0].facts;
  assert.deepEqual([sourceOnly.source_reached, sourceOnly.sink_reached, sourceOnly.full_path_reached], [true, false, false]);
  const valid = validationWith(sourceAndSink(plan), plan).probes[0].facts;
  assert.deepEqual([valid.source_reached, valid.sink_reached, valid.full_path_reached], [true, true, true]);
  assert.equal(valid.target_path_reached, true);
  const mismatch = validationWith([invocationFixture(probe, ["https://fixed.example/"]), sourceInvocationFixture(probe)], plan).probes[0].facts;
  assert.deepEqual([mismatch.source_reached, mismatch.sink_reached, mismatch.full_path_reached], [true, true, false]);
  const installOnly = [{ script_id: "script_0", timestamp: Date.parse("2026-12-29T00:00:05.000Z"), type: "hook_status", payload: { method: probe.hook_targets[0].method } }];
  const noHits = validationWith(installOnly, plan).probes[0].facts;
  assert.deepEqual([noHits.source_reached, noHits.sink_reached, noHits.full_path_reached], [false, false, false]);
});

test("non Source/Sink probes use declared required target methods", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  probe.source_observation = null;
  probe.hook_targets = [
    { template_id: "H05_SSL_ERROR", method: "android.webkit.SslErrorHandler.proceed()", required: true, event_role: "sink" },
    { template_id: "H05_SSL_ERROR", method: "com.insecureshop.util.CustomWebViewClient.onReceivedSslError", required: false, event_role: "sink" },
  ];
  const callbackOnly = { script_id: "script_1", index: 0, timestamp: Date.parse("2026-12-29T00:00:05.000Z"), type: "hook_invocation", payload: { method: "com.insecureshop.util.CustomWebViewClient.onReceivedSslError", args: [] } };
  const callbackValidation = validationWith([callbackOnly], plan);
  assert.equal(callbackValidation.probes[0].facts.full_path_reached, false);
  const proceedHit = { script_id: "script_0", index: 1, timestamp: Date.parse("2026-12-29T00:00:06.000Z"), type: "hook_invocation", payload: { method: "android.webkit.SslErrorHandler.proceed()", args: [] } };
  const proceedValidation = validationWith([proceedHit], plan);
  assert.equal(proceedValidation.probes[0].facts.full_path_reached, true);
});

test("multi-Probe dynamic aggregation never hides reached evidence", () => {
  const state = (status) => ({ probe_id: `p_${status}`, facts: status === "BLOCKED" ? { execution_blocked: true, full_path_reached: false } : { full_path_reached: status === "REACHED" } });
  const cases = [
    [["REACHED"], "REACHED"],
    [["BLOCKED"], "BLOCKED"],
    [["NOT_REACHED"], "NOT_REACHED"],
    [["REACHED", "BLOCKED"], "PARTIAL_REACHED"],
    [["REACHED", "NOT_REACHED"], "PARTIAL_REACHED"],
    [["BLOCKED", "NOT_REACHED"], "PARTIAL_BLOCKED"],
    [["REACHED", "REACHED"], "REACHED"],
    [["BLOCKED", "BLOCKED"], "BLOCKED"],
  ];
  for (const [input, expected] of cases) assert.equal(dynamicStatusFor(input.map(state)), expected);
  assert.equal(dynamicStatusFor([]), "NOT_RUN");
  assert.deepEqual(probeDynamicStatuses([state("REACHED"), state("BLOCKED")]).map((item) => item.status), ["REACHED", "BLOCKED"]);
});

function redirectionInstructions() {
  return [
    { offset: 0, opcode: "const-string", operands: 'v1, "extra_intent"' },
    { offset: 4, opcode: "invoke-virtual", operands: "v2, v1, Landroid/content/Intent;->getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;" },
    { offset: 8, opcode: "move-result-object", operands: "v0" },
    { offset: 10, opcode: "if-eqz", operands: "v0, +005h" },
    { offset: 12, opcode: "invoke-virtual", operands: "v3, v0, Lcom/insecureshop/WebView2Activity;->startActivity(Landroid/content/Intent;)V" },
    { offset: 20, opcode: "return-void", operands: "" },
  ];
}

test("Intent local register flow accepts continuous data and null guard", () => {
  const [relation] = analyzeIntentRedirections(redirectionInstructions());
  assert.equal(relation.verified, true);
  assert.equal(relation.evidence_status, "VERIFIED");
  assert.equal(relation.uncertainty_reason, null);
});

test("Intent register overwrite or different object write fails closed", () => {
  for (const overwrite of [
    { offset: 10, opcode: "const-string", operands: 'v0, "other"' },
    { offset: 10, opcode: "new-instance", operands: "v0, Landroid/content/Intent;" },
  ]) {
    const instructions = redirectionInstructions();
    instructions[3] = overwrite;
    const [relation] = analyzeIntentRedirections(instructions);
    assert.equal(relation.verified, false);
    assert.equal(relation.evidence_status, "INCONCLUSIVE");
    assert.equal(relation.uncertainty_reason, "REGISTER_OVERWRITTEN");
  }
});

test("uncertain branch or missing startActivity fails closed", () => {
  const branch = redirectionInstructions();
  branch[3] = { offset: 10, opcode: "if-eqz", operands: "v2, +005h" };
  assert.equal(analyzeIntentRedirections(branch)[0].uncertainty_reason, "BRANCH_BYPASSES_DATA_FLOW");
  const missing = redirectionInstructions().slice(0, 3);
  assert.equal(analyzeIntentRedirections(missing)[0].verified, false);
  assert.equal(analyzeIntentRedirections(missing)[0].uncertainty_reason, "START_ACTIVITY_NOT_FOUND");
});

test("report uses full_path coverage rather than any invocation status", () => {
  const plan = planFixture();
  const result = resultFixture(plan.probes[0], [], { status: "REACHED", coverage: { source_reached: true, sink_reached: true, full_path_reached: false } });
  const report = renderReport(manifestFixture(), plan, [result], []);
  assert.ok(report.includes("目标路径到达：0"));
  assert.ok(report.includes("目标路径未到达：1"));
});
