export const SSL_CONTROL_FLOW_STATES = Object.freeze([
  "UNCONDITIONAL_PROCEED",
  "CONDITIONAL_PROCEED",
  "CONDITIONAL_CANCEL",
  "CANCEL_ONLY",
  "MIXED_HANDLING",
  "CONTROL_FLOW_UNKNOWN",
  "CALLBACK_NOT_FOUND",
]);

const BRANCH = /^(if-|packed-switch|sparse-switch)/;
const COMPLEX = /^(packed-switch|sparse-switch|goto|throw)/;

export function classifySslControlFlow({ callbackFound = true, instructions, error } = {}) {
  if (!callbackFound) return { state: "CALLBACK_NOT_FOUND", evidence: [], limitations: ["ASC did not find the exact onReceivedSslError callback"] };
  if (!Array.isArray(instructions)) {
    return { state: "CONTROL_FLOW_UNKNOWN", evidence: [], limitations: [error || "ASC method disassembly is unavailable"] };
  }
  const invokes = instructions.filter((instruction) => /SslErrorHandler;->(proceed|cancel)\(\)V/.test(instruction.operands || ""));
  const proceed = invokes.filter((instruction) => instruction.operands.includes("->proceed()V"));
  const cancel = invokes.filter((instruction) => instruction.operands.includes("->cancel()V"));
  const evidence = invokes.map((instruction) => ({ offset: instruction.offset, opcode: instruction.opcode, operands: instruction.operands }));
  if (!proceed.length && !cancel.length) {
    return { state: "CONTROL_FLOW_UNKNOWN", evidence, limitations: ["Callback exists but no proceed/cancel invocation was identified"] };
  }
  const branches = instructions.filter((instruction) => BRANCH.test(instruction.opcode || ""));
  if (instructions.some((instruction) => COMPLEX.test(instruction.opcode || ""))) {
    return { state: "CONTROL_FLOW_UNKNOWN", evidence, limitations: ["Switch/goto/throw control flow requires further analysis"] };
  }
  if (proceed.length && cancel.length) {
    return { state: "MIXED_HANDLING", evidence, proceed_offsets: proceed.map((item) => item.offset), cancel_offsets: cancel.map((item) => item.offset), limitations: ["Both proceed and cancel exist; path conditions require review"] };
  }
  if (cancel.length) {
    return {
      state: branches.length ? "CONDITIONAL_CANCEL" : "CANCEL_ONLY",
      evidence,
      cancel_offsets: cancel.map((item) => item.offset),
      branch_count: branches.length,
      limitations: [],
    };
  }
  const handlerRegisters = new Set(proceed.map((instruction) => (instruction.operands.split(",")[0] || "").trim()));
  const nullGuards = branches.every((instruction) =>
    ["if-eqz", "if-nez"].includes(instruction.opcode) && handlerRegisters.has((instruction.operands.split(",")[0] || "").trim()),
  );
  if (branches.length && nullGuards) {
    return {
      state: "UNCONDITIONAL_PROCEED",
      evidence,
      proceed_offsets: proceed.map((item) => item.offset),
      null_guard_only: true,
      limitations: ["Only SslErrorHandler null guards were found; no certificate-error-based condition was identified"],
    };
  }
  return {
    state: branches.length ? "CONDITIONAL_PROCEED" : "UNCONDITIONAL_PROCEED",
    evidence,
    proceed_offsets: proceed.map((item) => item.offset),
    null_guard_only: false,
    branch_count: branches.length,
    limitations: branches.length ? ["Proceed depends on non-null-guard control flow; condition safety requires further analysis"] : [],
  };
}
