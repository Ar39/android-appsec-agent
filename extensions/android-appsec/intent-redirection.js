import { parseDexOperands } from "./webview-client.js";

const WRITE_OPCODES = /^(move|const|new-instance|iget|sget|aget|iput|sput|add|sub|mul|div|rem|and|or|xor|shl|shr|ushr|neg|not|int-to|long-to|float-to|double-to)/;
function writesRegister(instruction, register) {
  const destination = (instruction.operands || "").split(",")[0].trim();
  return destination === register && WRITE_OPCODES.test(instruction.opcode || "");
}

function registerWriteBetween(instructions, start, end, register) {
  return instructions.slice(start, end).filter((instruction) => writesRegister(instruction, register));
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
    const overwrites = registerWriteBetween(instructions, instructions.indexOf(resultMove) + 1, startIndex, intentRegister);
    const uncertainBranches = instructions.slice(instructions.indexOf(resultMove) + 1, startIndex)
      .map((candidate) => uncertainControlFlow(candidate, intentRegister, instructions, startIndex))
      .filter(Boolean);
    const verified = Boolean(startCall && !overwrites.length && !uncertainBranches.length);
    const uncertaintyReason = !startCall ? "START_ACTIVITY_NOT_FOUND" :
      overwrites.length ? "REGISTER_OVERWRITTEN" :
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
      evidence: [instruction, sourceCall, resultMove, nullGuard, ...overwrites, ...uncertainBranches.map((branch) => branch.instruction), startCall].filter(Boolean),
      limitations: [
        "The target component and its controllability are not established by this local data-flow relation",
        "An explicit startActivity call does not prove an external attacker can reach that target component",
        ...(uncertaintyReason ? [`Local Intent data-flow is inconclusive: ${uncertaintyReason}`] : []),
      ],
    });
  }
  return relations;
}
