import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyzeClientRegistrations, parseDexOperands } from "../extensions/android-appsec/webview-client.js";
import { materializeProbePlan } from "../extensions/android-appsec/planning.js";
import { validateEvidence } from "../extensions/android-appsec/evidence-validator.js";
import { analyzeFindingsWithModel } from "../extensions/android-appsec/finding-analyzer.js";
import { ArtifactStore } from "../extensions/android-appsec/artifacts.js";
import { plannerOutputFixture, staticFixture, manifestFixture } from "./fixtures.js";

const descriptor = "Lcom/insecureshop/util/CustomWebViewClient;";
const validInstructions = () => [
  { offset: 0, opcode: "check-cast", operands: "v0, Landroid/webkit/WebView;" },
  { offset: 2, opcode: "new-instance", operands: `v1, ${descriptor}` },
  { offset: 4, opcode: "invoke-direct", operands: `v1, ${descriptor}-><init>()V` },
  { offset: 6, opcode: "invoke-virtual", operands: "v0, v1, Landroid/webkit/WebView;->setWebViewClient(Landroid/webkit/WebViewClient;)V" },
];

function planWith(staticResult) {
  const output = plannerOutputFixture();
  output.candidates = [{ finding_candidate_id: "candidate_ssl", vulnerability_type: "webview_ssl_error_bypass", affected_component: "com.insecureshop.util.CustomWebViewClient", entry_component: "com.insecureshop.WebViewActivity", external_attack_claimed: true, source: "invalid TLS", sink: "proceed", attack_path: "WebView -> client -> callback -> proceed", preconditions: ["registered"], static_evidence_refs: ["sm_003", "sm_004"], manifest_reachability: "PUBLIC" }];
  output.probes = [];
  return materializeProbePlan(output, { runId: "run_unit", targetApk: "/tmp", packageName: "com.insecureshop", staticResult });
}

async function analyzeCase(staticResult) {
  const plan = planWith(staticResult);
  const validation = validateEvidence({ manifest: manifestFixture(), staticResult, plan, probeResults: [], packageName: "com.insecureshop" });
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ssl-chain-"));
  const store = ArtifactStore.create(root);
  store.initializeManifest(manifestFixture().target, manifestFixture().device);
  const output = {
    findings: [{ finding_candidate_id: "candidate_ssl", vulnerability_type: "webview_ssl_error_bypass", title: "ssl", severity: "HIGH", confidence: "HIGH", affected_component: "com.insecureshop.util.CustomWebViewClient", description: "test", attack_path: "chain", status: "VULNERABLE", static_evidence: [{ evidence_id: "static_sm_003", summary: "proceed" }, { evidence_id: "static_sm_004", summary: "registration" }], dynamic_evidence: [], counter_evidence: [], coverage_conditions: [], verification_steps: [], limitations: [], missing_evidence: [] }],
    supplemental_probes: [], analysis_limitations: [],
  };
  const ctx = { model: { id: "unit", provider: "unit" }, modelRegistry: { async complete() { return { stopReason: "stop", content: [{ type: "text", text: JSON.stringify(output) }] }; } } };
  try {
    const result = await analyzeFindingsWithModel({ ctx, store, signal: new AbortController().signal, skill: "SSL", plan, validation, round: 0, allowSupplemental: false });
    return result.findings[0].status;
  } finally { store.close(); fs.rmSync(root, { recursive: true, force: true }); }
}

test("complete WebView → client instance → callback → proceed chain is accepted", async () => {
  const [registration] = analyzeClientRegistrations(validInstructions());
  assert.equal(registration.verified, true);
  assert.equal(registration.webview_instance.verified, true);
  assert.equal(registration.client_instance.verified, true);
  assert.equal(await analyzeCase(staticFixture()), "VULNERABLE");
});

test("v1 and v10 are distinct register tokens", () => {
  const instructions = validInstructions();
  instructions[2].operands = `v10, ${descriptor}-><init>()V`;
  instructions[3].operands = "v0, v10, Landroid/webkit/WebView;->setWebViewClient(Landroid/webkit/WebViewClient;)V";
  assert.equal(analyzeClientRegistrations(instructions)[0].verified, false);
});

test("another WebView receiver cannot complete the chain", () => {
  const instructions = validInstructions();
  instructions[0].operands = "v10, Landroid/webkit/WebView;";
  const [registration] = analyzeClientRegistrations(instructions);
  assert.equal(registration.webview_instance.verified, false);
  assert.equal(registration.verified, false);
});

test("proceed from another Client or another Callback cannot complete the chain", async () => {
  const otherClient = staticFixture();
  otherClient.methods[2].class_name = "com.other.OtherWebViewClient";
  assert.equal(await analyzeCase(otherClient), "INCONCLUSIVE");
  const otherCallback = staticFixture();
  otherCallback.methods[2].method_name = "onOtherCallback";
  assert.equal(await analyzeCase(otherCallback), "INCONCLUSIVE");
});

test("registration without callback or callback without proceed is insufficient", async () => {
  const noProceed = staticFixture();
  noProceed.methods[2].evidence = [];
  assert.equal(await analyzeCase(noProceed), "INCONCLUSIVE");
  const noCallback = staticFixture();
  noCallback.methods[2].method_name = "onCreate";
  assert.equal(await analyzeCase(noCallback), "INCONCLUSIVE");
});

test("incomplete ASC operand format fails closed", () => {
  assert.deepEqual(parseDexOperands(undefined), { registers: [], target: null });
  const instructions = validInstructions();
  instructions[3].operands = "not-a-valid-invoke";
  assert.equal(analyzeClientRegistrations(instructions)[0].verified, false);
});
