import test from "node:test";
import assert from "node:assert/strict";
import { classifySslControlFlow } from "../extensions/android-appsec/ssl-control-flow.js";
import { analyzeClientRegistrations } from "../extensions/android-appsec/webview-client.js";

const proceed = (offset = 4) => ({ offset, opcode: "invoke-virtual", operands: "v2, Landroid/webkit/SslErrorHandler;->proceed()V" });
const cancel = (offset = 10) => ({ offset, opcode: "invoke-virtual", operands: "v2, Landroid/webkit/SslErrorHandler;->cancel()V" });
const ret = (offset) => ({ offset, opcode: "return-void", operands: "" });
const branch = (operands = "v3, +005h") => ({ offset: 0, opcode: "if-eqz", operands });

test("conditional proceed and conditional cancel follow real branch targets", () => {
  const conditionalProceed = classifySslControlFlow({ instructions: [branch(), proceed(), ret(10)] });
  assert.equal(conditionalProceed.state, "CONDITIONAL_PROCEED");
  assert.equal(conditionalProceed.paths.length, 2);
  const conditionalCancel = classifySslControlFlow({ instructions: [branch("v1, +005h"), cancel(4), ret(10)] });
  assert.equal(conditionalCancel.state, "CONDITIONAL_CANCEL");
});

test("different branches converging on proceed are unconditional in outcome", () => {
  const instructions = [
    branch(),
    proceed(),
    { offset: 6, opcode: "goto", operands: "+002h" },
    proceed(10),
    ret(12),
  ];
  const result = classifySslControlFlow({ instructions });
  assert.equal(result.state, "UNCONDITIONAL_PROCEED");
  assert.equal(result.all_terminal_paths_reach_sink, true);
  assert.equal(result.proceed_offsets.length, 2);
});

test("proceed and cancel on different paths are mixed, not automatically safe", () => {
  const result = classifySslControlFlow({ instructions: [branch(), proceed(), cancel(10), ret(12)] });
  assert.equal(result.state, "MIXED_HANDLING");
});

test("invalid branch targets and incomplete ASC output return CONTROL_FLOW_UNKNOWN", () => {
  assert.equal(classifySslControlFlow({ instructions: [branch("v3, +099h"), proceed(), ret(10)] }).state, "CONTROL_FLOW_UNKNOWN");
  assert.equal(classifySslControlFlow({ instructions: [] }).state, "CONTROL_FLOW_UNKNOWN");
  assert.equal(classifySslControlFlow({ instructions: [{ opcode: "invoke-virtual", operands: proceed().operands }] }).state, "CONTROL_FLOW_UNKNOWN");
});

test("helper predicates are exposed as unresolved instead of treated as trusted", () => {
  const instructions = [
    { offset: 0, opcode: "invoke-static", operands: "v3, Lcom/example/Trust;->isTrusted(Landroid/net/http/SslError;)Z" },
    { offset: 2, opcode: "move-result", operands: "v0" },
    { offset: 4, opcode: "if-eqz", operands: "v0, +005h" },
    proceed(6),
    ret(14),
  ];
  const result = classifySslControlFlow({ instructions });
  assert.equal(result.state, "CONDITIONAL_PROCEED");
  assert.equal(result.unresolved_helper_calls.length, 1);
  assert.ok(result.limitations.some((item) => item.includes("not verified")));
});

test("multiple direct proceed calls remain outcome-based and fully traced", () => {
  const result = classifySslControlFlow({ instructions: [proceed(0), proceed(4), ret(6)] });
  assert.equal(result.state, "UNCONDITIONAL_PROCEED");
  assert.equal(result.proceed_offsets.length, 2);
  assert.ok(result.basic_blocks.length >= 3);
});

test("WebViewClient registration verifies exact class and instance register", () => {
  const descriptor = "Lcom/insecureshop/util/CustomWebViewClient;";
  const instructions = [
    { offset: 0, opcode: "new-instance", operands: `v1, ${descriptor}` },
    { offset: 2, opcode: "invoke-direct", operands: `v1, ${descriptor}-><init>()V` },
    { offset: 4, opcode: "invoke-virtual", operands: "v0, v1, Landroid/webkit/WebView;->setWebViewClient(Landroid/webkit/WebViewClient;)V" },
  ];
  const [registration] = analyzeClientRegistrations(instructions);
  assert.equal(registration.client_class, "com.insecureshop.util.CustomWebViewClient");
  assert.equal(registration.verified, true);
  instructions[2].operands = `v2, ${descriptor}-><init>()V`;
  assert.equal(analyzeClientRegistrations(instructions)[0].verified, false);
});
