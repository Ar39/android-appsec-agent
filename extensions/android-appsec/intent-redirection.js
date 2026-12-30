import { parseDexOperands } from "./webview-client.js";

export const REGISTER_OVERWRITTEN = "REGISTER_OVERWRITTEN";
export const REGISTER_NOT_OVERWRITTEN = "REGISTER_NOT_OVERWRITTEN";
export const REGISTER_WRITE_UNKNOWN = "REGISTER_WRITE_UNKNOWN";

const DESTINATION_FIRST = { destination: "first", source: "remaining_operands" };
const FIELD_WRITE = { destination: null, field_value: "first", object_reference: "second_or_null" };
const NO_REGISTER_WRITE = { destination: null, source: "instruction_operands" };

function semantics(destination, sources) {
  return { destination, sources };
}

export const REGISTER_OPCODE_SEMANTICS = Object.fromEntries([
  ...[
    "move", "move-object", "move-wide", "move/from16", "move-object/from16", "move-wide/from16", "move/16", "move-object/16", "move-wide/16",
    "move-result", "move-result-object", "move-result-wide", "move-exception",
    "const", "const/4", "const/16", "const/high16", "const-wide", "const-wide/16", "const-wide/32", "const-wide/high16", "const-string", "const-string/jumbo", "const-class",
    "new-instance", "new-instance/jumbo", "new-array", "new-array/jumbo",
    "iget", "iget-object", "iget-wide", "iget-boolean", "iget-byte", "iget-char", "iget-short", "iget-object/jumbo", "iget-wide/jumbo",
    "sget", "sget-object", "sget-wide", "sget-boolean", "sget-byte", "sget-char", "sget-short", "sget-object/jumbo", "sget-wide/jumbo",
    "aget", "aget-object", "aget-wide", "aget-boolean", "aget-byte", "aget-char", "aget-short", "aget-object/jumbo", "aget-wide/jumbo",
    "instance-of", "array-length", "check-cast", "check-cast/jumbo",
    "cmpl-float", "cmpg-float", "cmpl-double", "cmpg-double", "cmp-long",
    "int-to-long", "int-to-float", "int-to-double", "int-to-byte", "int-to-char", "int-to-short",
    "long-to-int", "long-to-float", "long-to-double", "float-to-int", "float-to-long", "float-to-double",
    "double-to-int", "double-to-long", "double-to-float",
  ].map((opcode) => [opcode, { ...semantics("first", "remaining_operands"), ...(opcode.startsWith("check-cast") ? { preserves_reference: true } : {}) }]),
  ...[
    "add-int", "sub-int", "mul-int", "div-int", "rem-int", "neg-int", "not-int",
    "add-long", "sub-long", "mul-long", "div-long", "rem-long", "neg-long", "not-long",
    "add-float", "sub-float", "mul-float", "div-float", "rem-float", "neg-float",
    "add-double", "sub-double", "mul-double", "div-double", "rem-double", "neg-double",
    "and-int", "or-int", "xor-int", "shl-int", "shr-int", "ushr-int",
    "and-long", "or-long", "xor-long", "shl-long", "shr-long", "ushr-long",
  ].flatMap((base) => [base, `${base}/2addr`, `${base}/lit8`, `${base}/lit16`].map((opcode) => [opcode, semantics("first", "remaining_operands")])),
  ...["iput", "iput-object", "iput-wide", "iput-boolean", "iput-byte", "iput-char", "iput-short", "iput-object/jumbo", "iput-wide/jumbo"].map((opcode) => [opcode, FIELD_WRITE]),
  ...["sput", "sput-object", "sput-wide", "sput-boolean", "sput-byte", "sput-char", "sput-short", "sput-object/jumbo", "sput-wide/jumbo"].map((opcode) => [opcode, { destination: null, field_value: "first", object_reference: null }]),
  ...["invoke-virtual", "invoke-virtual/range", "invoke-static", "invoke-static/range", "invoke-direct", "invoke-direct/range", "invoke-super", "invoke-super/range", "invoke-interface", "invoke-interface/range"].map((opcode) => [opcode, { destination: null, invocation_registers: "operands" }]),
  ...["return", "return-object", "return-wide", "return-void", "throw", "monitor-enter", "monitor-exit", "nop", "goto", "goto/16", "goto/32", "packed-switch", "sparse-switch", "array-fill", "array-copy", "fill-array-data", "filled-new-array", "filled-new-array/range"].map((opcode) => [opcode, NO_REGISTER_WRITE]),
  ...["if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le", "if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez"].map((opcode) => [opcode, NO_REGISTER_WRITE]),
]);

const REGISTER_PATTERN = /^v\d+$/;

export function analyzeRegisterWrite(instruction, register) {
  if (!instruction || !REGISTER_PATTERN.test(register)) return REGISTER_WRITE_UNKNOWN;
  const opcode = instruction.opcode || "";
  const semantic = REGISTER_OPCODE_SEMANTICS[opcode];
  if (!semantic) return REGISTER_WRITE_UNKNOWN;
  if (semantic.invocation_registers || semantic.field_value || semantic.object_reference !== undefined) {
    if (!parseDexOperands(instruction.operands).target) return REGISTER_WRITE_UNKNOWN;
  }
  if (semantic.destination !== "first") return REGISTER_NOT_OVERWRITTEN;
  const destination = (instruction.operands || "").split(",")[0].trim();
  if (!REGISTER_PATTERN.test(destination)) return REGISTER_WRITE_UNKNOWN;
  return destination === register ? REGISTER_OVERWRITTEN : REGISTER_NOT_OVERWRITTEN;
}

function registerWriteBetween(instructions, start, end, register) {
  const overwrites = [];
  const aliases = [];
  const unknown = [];
  for (const instruction of instructions.slice(start, end)) {
    const result = analyzeRegisterWrite(instruction, register);
    if (result === REGISTER_OVERWRITTEN) {
      if (REGISTER_OPCODE_SEMANTICS[instruction.opcode]?.preserves_reference) aliases.push(instruction);
      else overwrites.push(instruction);
    } else if (result === REGISTER_WRITE_UNKNOWN) unknown.push(instruction);
  }
  return { overwrites, aliases, unknown };
}

const NULL_GUARD_OPCODES = new Set(["if-eqz", "if-nez"]);
const CONDITIONAL_OPCODES = new Set([
  "if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le",
  "if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez",
]);

function branchTarget(instruction) {
  const match = (instruction.operands || "").match(/([+-])([0-9a-fA-F]+)h(?:\s|$)/);
  if (!match) return null;
  // ASC emits byte offsets while Dalvik branch operands are signed code units.
  return instruction.offset + Number.parseInt(match[2], 16) * (match[1] === "-" ? -2 : 2);
}

function linearPathReachesStart(instructions, fromOffset, startOffset) {
  if (fromOffset > startOffset) return false;
  if (fromOffset === startOffset) return true;
  for (const instruction of instructions) {
    if (instruction.offset < fromOffset || instruction.offset >= startOffset) continue;
    if (/^(return|throw|packed-switch|sparse-switch|goto|if-)/.test(instruction.opcode)) return false;
  }
  return true;
}

function analyzeLocalBranch(instruction, intentRegister, instructions, startIndex) {
  const opcode = instruction.opcode || "";
  const isGoto = /^goto(\/16|\/32)?$/.test(opcode);
  if (!isGoto && !CONDITIONAL_OPCODES.has(opcode)) return { reason: "UNSUPPORTED_CONTROL_FLOW", instruction };
  const target = branchTarget(instruction);
  if (target === null || target <= instruction.offset || !instructions.some((candidate) => candidate.offset === target)) {
    return { reason: "BRANCH_TARGET_UNRESOLVED", instruction, target_offset: target };
  }
  const startOffset = instructions[startIndex]?.offset;
  const fallthrough = instructions[instructions.indexOf(instruction) + 1]?.offset;
  if (!fallthrough) return { reason: "BRANCH_TARGET_UNRESOLVED", instruction, target_offset: target };
  if (NULL_GUARD_OPCODES.has(opcode) && (instruction.operands || "").split(",")[0].trim() === intentRegister) {
    const nonNullPath = (opcode === "if-eqz" ? "FALSE" : "TRUE") === "TRUE" ? target : fallthrough;
    const nullPath = (opcode === "if-eqz" ? "TRUE" : "FALSE") === "TRUE" ? target : fallthrough;
    const nonNullReaches = linearPathReachesStart(instructions, nonNullPath, startOffset);
    const nullReaches = linearPathReachesStart(instructions, nullPath, startOffset);
    if (!nonNullReaches || nullReaches) return { reason: "NULL_GUARD_DIRECTION", instruction, target_offset: target, non_null_reaches: nonNullReaches, null_reaches: nullReaches };
    return null;
  }
  const targetReaches = linearPathReachesStart(instructions, target, startOffset);
  const fallthroughReaches = isGoto ? false : linearPathReachesStart(instructions, fallthrough, startOffset);
  if (!targetReaches || !fallthroughReaches) {
    return { reason: "BRANCH_BYPASSES_DATA_FLOW", instruction, target_offset: target, target_reaches: targetReaches, fallthrough_reaches: fallthroughReaches };
  }
  return null;
}

function uncertainControlFlow(instruction, intentRegister, instructions, startIndex) {
  const opcode = instruction.opcode || "";
  if (/^(packed-switch|sparse-switch|throw)/.test(opcode)) return { reason: "UNSUPPORTED_CONTROL_FLOW", instruction };
  if (opcode.startsWith("if-") || /^goto(\/16|\/32)?$/.test(opcode)) {
    return analyzeLocalBranch(instruction, intentRegister, instructions, startIndex);
  }
  if (/^return/.test(opcode)) return { reason: "UNREACHABLE_START_ACTIVITY", instruction };
  return null;
}

export function analyzeIntentRedirections(instructions) {
  if (!Array.isArray(instructions)) return [];
  const relations = [];
  for (const [index, instruction] of instructions.entries()) {
    if (instruction.opcode !== "const-string") continue;
    const keyMatch = (instruction.operands || "").match(/^[^,]+,\s*"([^"]+)"$/);
    if (!keyMatch) continue;
    const extraKey = keyMatch[1];
    const keyRegister = (instruction.operands || "").split(",")[0].trim();
    const sourceCall = instructions.slice(index + 1, index + 8).find((candidate) => {
      const parsed = parseDexOperands(candidate.operands);
      return parsed.owner === "Landroid/content/Intent;" && parsed.target?.startsWith("getParcelableExtra(") && parsed.registers.includes(keyRegister);
    });
    if (!sourceCall) continue;
    const resultMove = instructions.slice(instructions.indexOf(sourceCall) + 1, instructions.indexOf(sourceCall) + 5).find((candidate) => candidate.opcode === "move-result-object");
    if (!resultMove) continue;
    const intentRegister = (resultMove.operands || "").trim();
    const startCall = instructions.slice(instructions.indexOf(resultMove) + 1).find((candidate) => {
      const parsed = parseDexOperands(candidate.operands);
      return parsed.target?.startsWith("startActivity(") && parsed.registers.includes(intentRegister);
    });
    const startIndex = startCall ? instructions.indexOf(startCall) : instructions.length;
    const nullGuard = instructions.slice(instructions.indexOf(resultMove) + 1, startIndex + 1).find((candidate) =>
      ["if-eqz", "if-nez"].includes(candidate.opcode) && (candidate.operands || "").split(",")[0].trim() === intentRegister,
    );
    const { overwrites, aliases, unknown: unknownWrites } = registerWriteBetween(instructions, instructions.indexOf(resultMove) + 1, startIndex, intentRegister);
    const uncertainBranches = instructions.slice(instructions.indexOf(resultMove) + 1, startIndex)
      .map((candidate) => uncertainControlFlow(candidate, intentRegister, instructions, startIndex))
      .filter(Boolean);
    const verified = Boolean(startCall && !overwrites.length && !unknownWrites.length && !uncertainBranches.length);
    const uncertaintyReason = !startCall ? "START_ACTIVITY_NOT_FOUND" :
      overwrites.length ? "REGISTER_OVERWRITTEN" :
      unknownWrites.length ? "REGISTER_WRITE_UNKNOWN" :
      uncertainBranches.length ? uncertainBranches[0].reason : null;
    relations.push({
      extra_key: extraKey,
      source_offset: sourceCall.offset,
      start_offset: startCall?.offset ?? null,
      intent_register: intentRegister,
      null_guard_offset: nullGuard?.offset ?? null,
      target_component: null,
      verified,
      evidence_status: verified ? "VERIFIED" : "INCONCLUSIVE",
      uncertainty_reason: uncertaintyReason,
      evidence: [instruction, sourceCall, resultMove, nullGuard, ...overwrites, ...aliases, ...unknownWrites, ...uncertainBranches.map((branch) => branch.instruction), startCall].filter(Boolean),
      limitations: [
        "The target component and its controllability are not established by this local data-flow relation",
        "An explicit startActivity call does not prove an external attacker can reach that target component",
        ...(uncertaintyReason ? [`Local Intent data-flow is inconclusive: ${uncertaintyReason}`] : []),
      ],
    });
  }
  return relations;
}
