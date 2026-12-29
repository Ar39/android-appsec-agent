import test from "node:test";
import assert from "node:assert/strict";
import { classifySslControlFlow } from "../extensions/android-appsec/ssl-control-flow.js";
import { hookTemplateMap } from "../extensions/android-appsec/template-registry.js";
import { analyzeFindingsWithModel } from "../extensions/android-appsec/finding-analyzer.js";
import { materializeProbePlan } from "../extensions/android-appsec/planning.js";
import { validateEvidence } from "../extensions/android-appsec/evidence-validator.js";
import { ArtifactStore } from "../extensions/android-appsec/artifacts.js";
import { plannerOutputFixture, staticFixture, manifestFixture } from "./fixtures.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const proceed = { offset: 4, opcode: "invoke-virtual", operands: "v2, Landroid/webkit/SslErrorHandler;->proceed()V" };
const cancel = { offset: 8, opcode: "invoke-virtual", operands: "v2, Landroid/webkit/SslErrorHandler;->cancel()V" };

test("SSL classifier: unconditional proceed and handler null guard", () => {
  assert.equal(classifySslControlFlow({ instructions: [proceed] }).state, "UNCONDITIONAL_PROCEED");
  const guarded = classifySslControlFlow({ instructions: [{ offset: 0, opcode: "if-eqz", operands: "v2, +005h" }, proceed, { offset: 10, opcode: "return-void", operands: "" }] });
  assert.equal(guarded.state, "UNCONDITIONAL_PROCEED");
  assert.equal(guarded.null_guard_only, true);
});

test("SSL classifier: cancel only and conditional cancel", () => {
  assert.equal(classifySslControlFlow({ instructions: [cancel] }).state, "CANCEL_ONLY");
  assert.equal(classifySslControlFlow({ instructions: [{ offset: 0, opcode: "if-eqz", operands: "v1, +005h" }, cancel, { offset: 10, opcode: "return-void", operands: "" }] }).state, "CONDITIONAL_CANCEL");
});

test("SSL classifier: conditional proceed requires condition analysis", () => {
  const result = classifySslControlFlow({ instructions: [{ offset: 0, opcode: "if-eqz", operands: "v3, +005h" }, proceed, { offset: 10, opcode: "return-void", operands: "" }] });
  assert.equal(result.state, "CONDITIONAL_PROCEED");
});

test("SSL classifier: mixed handling, callback absent and unknown control flow", () => {
  assert.equal(classifySslControlFlow({ instructions: [proceed, cancel] }).state, "MIXED_HANDLING");
  assert.equal(classifySslControlFlow({ callbackFound: false }).state, "CALLBACK_NOT_FOUND");
  assert.equal(classifySslControlFlow({ instructions: undefined }).state, "CONTROL_FLOW_UNKNOWN");
  assert.equal(classifySslControlFlow({ instructions: [{ offset: 0, opcode: "packed-switch", operands: "v1, +10h" }, proceed] }).state, "CONTROL_FLOW_UNKNOWN");
});

test("SSL template includes read-only proceed/cancel observation and no bypass", () => {
  const template = hookTemplateMap.get("H05_SSL_ERROR");
  const methods = template.methods.map((item) => item.method);
  assert.ok(methods.includes("android.webkit.SslErrorHandler.proceed()"));
  assert.ok(methods.includes("android.webkit.SslErrorHandler.cancel()"));
  assert.ok(template.safety_constraints.includes("never_bypass_ssl_validation"));
  assert.equal(template.capture.log_retval, false);
});

test("conditional SSL proceed is downgraded even with proceed and registration evidence", async () => {
  const output = plannerOutputFixture();
  output.candidates = [{
    finding_candidate_id: "candidate_ssl", vulnerability_type: "webview_ssl_error_bypass", affected_component: "com.insecureshop.util.CustomWebViewClient",
    entry_component: "com.insecureshop.WebViewActivity", external_attack_claimed: true, source: "invalid TLS URL", sink: "SslErrorHandler.proceed",
    attack_path: "URL -> conditional proceed", preconditions: ["client registered"], static_evidence_refs: ["sm_003", "sm_004"], manifest_reachability: "PUBLIC",
  }];
  output.probes = [];
  const staticResult = staticFixture();
  staticResult.methods[2].ssl_control_flow = { state: "CONDITIONAL_PROCEED", evidence: [] };
  const plan = materializeProbePlan(output, { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult });
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult, plan, probeResults: [], packageName: "com.insecureshop" });
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ssl-finding-"));
  const store = ArtifactStore.create(root);
  store.initializeManifest(manifestFixture().target, manifestFixture().device);
  const model = {
    model: { id: "unit", provider: "unit" },
    modelRegistry: { async complete() { return { stopReason: "stop", content: [{ type: "text", text: JSON.stringify({
      findings: [{ finding_candidate_id: "candidate_ssl", vulnerability_type: "webview_ssl_error_bypass", title: "conditional", severity: "HIGH", confidence: "HIGH", affected_component: "com.insecureshop.util.CustomWebViewClient", description: "test", attack_path: "conditional", status: "VULNERABLE", static_evidence: [{ evidence_id: "static_sm_003", summary: "proceed" }, { evidence_id: "static_sm_004", summary: "registration" }], dynamic_evidence: [], counter_evidence: [], coverage_conditions: [], verification_steps: [], limitations: [], missing_evidence: [] }],
      supplemental_probes: [], analysis_limitations: [],
    }) }] }; } },
  };
  try {
    const result = await analyzeFindingsWithModel({ ctx: model, store, signal: new AbortController().signal, skill: "SSL", plan, validation, round: 0, allowSupplemental: false });
    assert.equal(result.findings[0].status, "INCONCLUSIVE");
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
});
