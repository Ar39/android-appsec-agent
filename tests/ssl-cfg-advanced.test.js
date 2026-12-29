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
    { offset: 0, opcode: "check-cast", operands: "v0, Landroid/webkit/WebView;" },
    { offset: 2, opcode: "new-instance", operands: `v1, ${descriptor}` },
    { offset: 4, opcode: "invoke-direct", operands: `v1, ${descriptor}-><init>()V` },
    { offset: 6, opcode: "invoke-virtual", operands: "v0, v1, Landroid/webkit/WebView;->setWebViewClient(Landroid/webkit/WebViewClient;)V" },
  ];
  const [registration] = analyzeClientRegistrations(instructions);
  assert.equal(registration.client_class, "com.insecureshop.util.CustomWebViewClient");
  assert.equal(registration.verified, true);
  instructions[2].operands = `v2, ${descriptor}-><init>()V`;
  assert.equal(analyzeClientRegistrations(instructions)[0].verified, false);
});

test("Null Guard direction: proceed on null is never unconditional", () => {
  const nullProceed = [
    { offset: 0, opcode: "if-eqz", operands: "v2, +003h" },
    ret(2),
    ret(4),
    proceed(6),
    ret(8),
  ];
  const result = classifySslControlFlow({ instructions: nullProceed });
  assert.equal(result.state, "CONDITIONAL_PROCEED");
  assert.equal(result.null_guard_direction_verified, false);
});

test("Null Guard direction: non-null proceed and null return is unconditional", () => {
  const instructions = [
    { offset: 0, opcode: "if-eqz", operands: "v2, +003h" },
    proceed(2),
    ret(4),
    ret(6),
  ];
  const result = classifySslControlFlow({ instructions });
  assert.equal(result.state, "UNCONDITIONAL_PROCEED");
  assert.equal(result.null_guard_direction_verified, true);
});

test("Null Guard direction: proceed on both null states is still conditional", () => {
  const instructions = [
    { offset: 0, opcode: "if-eqz", operands: "v2, +003h" },
    proceed(2),
    ret(4),
    proceed(6),
    ret(8),
  ];
  const result = classifySslControlFlow({ instructions });
  assert.equal(result.state, "CONDITIONAL_PROCEED");
  assert.equal(result.all_terminal_paths_reach_sink, true);
  assert.equal(result.null_guard_direction_verified, false);
});

test("if-nez uses the inverse handler state", () => {
  const instructions = [
    { offset: 0, opcode: "if-nez", operands: "v2, +003h" },
    ret(2),
    ret(4),
    proceed(6),
    ret(8),
  ];
  const result = classifySslControlFlow({ instructions });
  assert.equal(result.state, "UNCONDITIONAL_PROCEED");
});

test("goto, goto/16 and goto/32 resolve forward code-unit targets", () => {
  for (const opcode of ["goto", "goto/16", "goto/32"]) {
    const result = classifySslControlFlow({ instructions: [proceed(0), { offset: 2, opcode, operands: "+002h" }, ret(6)] });
    assert.equal(result.state, "UNCONDITIONAL_PROCEED", opcode);
    const jump = result.basic_blocks.find((block) => block.offset === 2);
    assert.equal(jump.outgoing[0].target, 6, opcode);
  }
});

test("negative goto resolves backward targets without treating them as fallthrough", () => {
  const instructions = [
    { offset: 0, opcode: "if-eqz", operands: "v3, +003h" },
    proceed(2),
    ret(4),
    { offset: 6, opcode: "goto/16", operands: "-001h" },
    ret(8),
  ];
  const result = classifySslControlFlow({ instructions });
  assert.equal(result.state, "CONDITIONAL_PROCEED");
  assert.equal(result.basic_blocks.find((block) => block.offset === 6).outgoing[0].target, 4);
});

test("offset units are explicit and unsupported units fail closed", () => {
  const instructions = [
    { offset: 0, opcode: "if-eqz", operands: "v3, +005h" },
    proceed(2),
    ret(5),
    ret(7),
  ];
  assert.equal(classifySslControlFlow({ instructions, offsetUnit: "byte" }).state, "CONTROL_FLOW_UNKNOWN");
  assert.equal(classifySslControlFlow({ instructions, offsetUnit: "code_unit" }).state, "CONDITIONAL_PROCEED");
  assert.equal(classifySslControlFlow({ instructions, offsetUnit: "bits" }).state, "CONTROL_FLOW_UNKNOWN");
});
