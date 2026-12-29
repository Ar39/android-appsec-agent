import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { materializeProbePlan } from "../extensions/android-appsec/planning.js";
import { validateEvidence } from "../extensions/android-appsec/evidence-validator.js";
import { analyzeFindingsWithModel } from "../extensions/android-appsec/finding-analyzer.js";
import { ArtifactStore } from "../extensions/android-appsec/artifacts.js";
import { plannerOutputFixture, staticFixture, manifestFixture, resultFixture, invocationFixture, sourceInvocationFixture } from "./fixtures.js";

function planFixture() {
  return materializeProbePlan(plannerOutputFixture(), { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult: staticFixture() });
}
function validationWith(hits, plan = planFixture(), overrides = {}) {
  const probe = plan.probes[0];
  const result = resultFixture(probe, hits, overrides);
  return validateEvidence({ manifest: manifestFixture(), staticResult: staticFixture(), plan, probeResults: [result], packageName: "com.insecureshop" });
}
function sourceAndSink(plan) {
  const probe = plan.probes[0];
  return [invocationFixture(probe, [probe.canary_url]), sourceInvocationFixture(probe)];
}

test("Intent Canary entering loadUrl produces a fully traceable Source → Sink correlation", () => {
  const plan = planFixture();
  const validation = validationWith(sourceAndSink(plan), plan);
  const correlation = validation.probes[0].source_sink_correlation;
  assert.equal(correlation.status, "CONFIRMED");
  assert.equal(correlation.run_id, "run_unit");
  assert.equal(correlation.device_id, "device");
  assert.equal(correlation.target_process.pid, 123);
  assert.equal(correlation.source_event_id, "dynamic_probe_001_1");
  assert.equal(correlation.sink_event_id, "dynamic_probe_001_0");
  assert.equal(correlation.canary_id, plan.probes[0].canary_nonce);
  assert.equal(correlation.argument_sha256.length, 64);
  assert.equal(correlation.call_chain.business_method, "com.insecureshop.WebViewActivity.onCreate");
  assert.ok(validation.probes[0].facts.url_evidence_states.includes("URL_SOURCE_TO_LOAD_CONFIRMED"));
});

test("Source Canary with a fixed sink URL cannot confirm data flow", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const validation = validationWith([invocationFixture(probe, ["https://fixed.example/"]), sourceInvocationFixture(probe)], plan);
  assert.equal(validation.probes[0].source_sink_correlation.status, "CANARY_MISMATCH");
  assert.equal(validation.probes[0].facts.source_sink_confirmed, false);
});

test("Canary in another WebView invocation cannot be stitched into the target path", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const sink = invocationFixture(probe, [probe.canary_url]);
  sink.payload.backtrace = ["at com.insecureshop.WebView2Activity.onCreate(WebView2Activity.kt:40)"];
  const validation = validationWith([sink, sourceInvocationFixture(probe)], plan);
  assert.equal(validation.probes[0].source_sink_correlation.status, "INVOCATION_MISMATCH");
});

test("events from different runs or devices cannot correlate", () => {
  const plan = planFixture();
  const [sink, source] = sourceAndSink(plan);
  source.run_id = "run_other";
  const validation = validationWith([sink, source], plan);
  assert.equal(validation.probes[0].source_sink_correlation.status, "RUN_OR_DEVICE_MISMATCH");
  const deviceValidation = validationWith(sourceAndSink(plan), plan, { device_id: "other-device" });
  assert.equal(deviceValidation.probes[0].source_sink_correlation.status, "RUN_OR_DEVICE_MISMATCH");
});

test("events from different processes cannot correlate", () => {
  const plan = planFixture();
  const [sink, source] = sourceAndSink(plan);
  source.payload.threadId = 456;
  const validation = validationWith([sink, source], plan);
  assert.equal(validation.probes[0].source_sink_correlation.status, "PROCESS_MISMATCH");
});

test("same process but different business invocation cannot correlate", () => {
  const plan = planFixture();
  const [sink, source] = sourceAndSink(plan);
  source.payload.backtrace = ["at com.insecureshop.WebViewActivity.onResume(WebViewActivity.kt:90)"];
  const validation = validationWith([sink, source], plan);
  assert.equal(validation.probes[0].source_sink_correlation.status, "INVOCATION_MISMATCH");
});

test("missing Canary or call-chain evidence returns INCONCLUSIVE", async () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  const sink = invocationFixture(probe, [probe.canary_url]);
  const source = sourceInvocationFixture(probe);
  delete source.payload.retval;
  const validation = validationWith([sink, source], plan);
  assert.equal(validation.probes[0].source_sink_correlation.status, "CANARY_MISMATCH");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "source-sink-model-"));
  const store = ArtifactStore.create(root);
  store.initializeManifest(manifestFixture().target, manifestFixture().device);
  const modelOutput = {
    findings: [{ finding_candidate_id: "candidate_url", vulnerability_type: "untrusted_webview_url", title: "unconfirmed", severity: "HIGH", confidence: "HIGH", affected_component: "com.insecureshop.WebViewActivity", description: "test", attack_path: "Intent -> loadUrl", status: "VULNERABLE", static_evidence: [{ evidence_id: "static_sm_001", summary: "sink" }], dynamic_evidence: [{ evidence_id: "dynamic_probe_001_0", summary: "sink" }], counter_evidence: [], coverage_conditions: [], verification_steps: [], limitations: [], missing_evidence: [] }],
    supplemental_probes: [], analysis_limitations: [],
  };
  const ctx = { model: { id: "unit", provider: "unit" }, modelRegistry: { async complete() { return { stopReason: "stop", content: [{ type: "text", text: JSON.stringify(modelOutput) }] }; } } };
  try {
    const analysis = await analyzeFindingsWithModel({ ctx, store, signal: new AbortController().signal, skill: "URL", plan, validation, round: 0, allowSupplemental: false });
    assert.equal(analysis.findings[0].status, "INCONCLUSIVE");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test("Sink-only and source-only observations never become a data-flow proof", () => {
  const plan = planFixture();
  const probe = plan.probes[0];
  assert.equal(validationWith([invocationFixture(probe, [probe.canary_url])], plan).probes[0].source_sink_correlation.status, "SOURCE_OR_SINK_NOT_OBSERVED");
  assert.equal(validationWith([sourceInvocationFixture(probe)], plan).probes[0].source_sink_correlation.status, "SOURCE_OR_SINK_NOT_OBSERVED");
  const noSourcePlan = planFixture();
  delete noSourcePlan.probes[0].source_observation;
  assert.equal(validationWith([invocationFixture(noSourcePlan.probes[0], [noSourcePlan.probes[0].canary_url])], noSourcePlan).probes[0].source_sink_correlation.status, "SOURCE_OBSERVATION_MISSING");
});

test("different real invocation contexts never correlate even with the same business method", () => {
  const plan = planFixture();
  const [sink, source] = sourceAndSink(plan);
  source.payload.invocation_context.root_invocation_id = "invoke-2";
  const validation = validationWith([sink, source], plan);
  assert.equal(validation.probes[0].source_sink_correlation.status, "INVOCATION_MISMATCH");
  assert.equal(validation.probes[0].source_sink_correlation.invocation_id, undefined);
});

test("nested events may share a root invocation, recursive invocations remain isolated", () => {
  const plan = planFixture();
  const [sink, source] = sourceAndSink(plan);
  source.payload.invocation_context.parent_invocation_id = "invoke-1";
  source.payload.invocation_context.depth = 1;
  const confirmed = validationWith([sink, source], plan).probes[0].source_sink_correlation;
  assert.equal(confirmed.status, "CONFIRMED");
  assert.equal(confirmed.invocation_id, "invoke-1");
  source.payload.invocation_context.root_invocation_id = "invoke-recursive-2";
  const rejected = validationWith([sink, source], plan).probes[0].source_sink_correlation;
  assert.equal(rejected.status, "INVOCATION_MISMATCH");
});

test("missing runtime invocation context is an explicit capability limitation", () => {
  const plan = planFixture();
  const [sink, source] = sourceAndSink(plan);
  delete source.payload.invocation_context;
  const validation = validationWith([sink, source], plan);
  assert.equal(validation.probes[0].source_sink_correlation.status, "INVOCATION_CONTEXT_UNAVAILABLE");
  assert.equal(validation.probes[0].source_sink_correlation.confirmed, false);
});

test("Source arriving after Sink is rejected even with a shared invocation context", () => {
  const plan = planFixture();
  const [sink, source] = sourceAndSink(plan);
  source.timestamp = sink.timestamp + 1;
  const validation = validationWith([sink, source], plan);
  assert.equal(validation.probes[0].source_sink_correlation.status, "INVOCATION_ORDER_MISMATCH");
});
