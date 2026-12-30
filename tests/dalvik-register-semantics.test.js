import test from "node:test";
import assert from "node:assert/strict";
import {
  analyzeRegisterWrite,
  analyzeIntentRedirections,
  REGISTER_OVERWRITTEN,
  REGISTER_NOT_OVERWRITTEN,
  REGISTER_WRITE_UNKNOWN,
} from "../extensions/android-appsec/intent-redirection.js";

test("real destination-register writes are detected", () => {
  for (const instruction of [
    { opcode: "move-object", operands: "v0, v1" },
    { opcode: "instance-of", operands: "v0, v1, Ljava/lang/String;" },
    { opcode: "array-length", operands: "v0, v1" },
    { opcode: "check-cast", operands: "v0, Landroid/content/Intent;" },
    { opcode: "move-exception", operands: "v0" },
    { opcode: "add-int", operands: "v0, v1, v2" },
    { opcode: "add-int/lit8", operands: "v0, v1, 1" },
    { opcode: "new-instance", operands: "v0, Landroid/content/Intent;" },
    { opcode: "iget-object", operands: "v0, v1, LSomeClass;->field:Ljava/lang/Object;" },
    { opcode: "sget-object", operands: "v0, LSomeClass;->field:Ljava/lang/Object;" },
    { opcode: "aget-object", operands: "v0, v1, v2" },
    { opcode: "cmpl-float", operands: "v0, v1, v2" },
  ]) {
    assert.equal(analyzeRegisterWrite(instruction, "v0"), REGISTER_OVERWRITTEN, instruction.opcode);
    assert.equal(analyzeRegisterWrite(instruction, "v1"), REGISTER_NOT_OVERWRITTEN, instruction.opcode);
  }
});

test("field writes and method invocations are not destination-register writes", () => {
  for (const instruction of [
    { opcode: "iput-object", operands: "v0, v1, LSomeClass;->field:Ljava/lang/Object;" },
    { opcode: "sput-object", operands: "v0, LSomeClass;->field:Ljava/lang/Object;" },
    { opcode: "invoke-virtual", operands: "{v0}, LSomeClass;->method()V" },
    { opcode: "invoke-static", operands: "v0, LSomeClass;->method()V" },
    { opcode: "return-object", operands: "v0" },
    { opcode: "if-eqz", operands: "v0, +005h" },
  ]) {
    assert.equal(analyzeRegisterWrite(instruction, "v0"), REGISTER_NOT_OVERWRITTEN, instruction.opcode);
  }
});

test("unknown opcodes and malformed operands return REGISTER_WRITE_UNKNOWN", () => {
  for (const instruction of [
    { opcode: "mystery-op", operands: "v0" },
    { opcode: "move-object", operands: "not-a-register, v1" },
    { opcode: "invoke-virtual", operands: "not-a-valid-invocation" },
    { opcode: "iput-object", operands: "not-a-valid-field-write" },
  ]) {
    assert.equal(analyzeRegisterWrite(instruction, "v0"), REGISTER_WRITE_UNKNOWN, instruction.opcode);
  }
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

test("field writes do not invalidate an otherwise continuous Intent flow", () => {
  for (const instruction of [
    { offset: 11, opcode: "iput-object", operands: "v0, v1, LSomeClass;->field:Ljava/lang/Object;" },
    { offset: 11, opcode: "sput-object", operands: "v0, LSomeClass;->field:Ljava/lang/Object;" },
    { offset: 11, opcode: "invoke-virtual", operands: "{v0}, LSomeClass;->method()V" },
  ]) {
    const flow = validFlow();
    flow.splice(3, 0, instruction);
    const [relation] = analyzeIntentRedirections(flow);
    assert.equal(relation.verified, true, instruction.opcode);
  }
});

test("destination writes and unknown instructions invalidate Intent flow", () => {
  for (const instruction of [
    { offset: 11, opcode: "move-object", operands: "v0, v1" },
    { offset: 11, opcode: "instance-of", operands: "v0, v1, Ljava/lang/String;" },
    { offset: 11, opcode: "array-length", operands: "v0, v1" },
    { offset: 11, opcode: "check-cast", operands: "v0, Landroid/content/Intent;" },
    { offset: 11, opcode: "move-exception", operands: "v0" },
    { offset: 11, opcode: "mystery-op", operands: "v0" },
    { offset: 11, opcode: "move-object", operands: "not-a-register, v1" },
  ]) {
    const flow = validFlow();
    flow.splice(3, 0, instruction);
    const [relation] = analyzeIntentRedirections(flow);
    if (instruction.opcode === "check-cast") {
      assert.equal(relation.verified, true);
      assert.equal(relation.evidence_status, "VERIFIED");
      assert.equal(relation.uncertainty_reason, null);
    } else {
      assert.equal(relation.verified, false, instruction.opcode);
      assert.equal(relation.evidence_status, "INCONCLUSIVE", instruction.opcode);
      assert.ok(["REGISTER_OVERWRITTEN", "REGISTER_WRITE_UNKNOWN"].includes(relation.uncertainty_reason), instruction.opcode);
    }
  }
});
