import { parseDexOperands } from "./webview-client.js";

const WRITE_OPCODES = /^(move|const|new-instance|iget|sget|aget|iput|sput|add|sub|mul|div|rem|and|or|xor|shl|shr|ushr|neg|not|int-to|long-to|float-to|double-to)/;
function writesRegister(instruction, register) {
  const destination = (instruction.operands || "").split(",")[0].trim();
  return destination === register && WRITE_OPCODES.test(instruction.opcode || "");
}

function registerWriteBetween(instructions, start, end, register) {
  return instructions.slice(start, end).filter((instruction) => writesRegister(instruction, register));
}

function uncertainControlFlow(instruction, intentRegister) {
  if (["if-eqz", "if-nez"].includes(instruction.opcode)) {
    return (instruction.operands || "").split(",")[0].trim() !== intentRegister;
  }
  return /^(packed-switch|sparse-switch|goto)/.test(instruction.opcode || "");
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
    const uncertainBranches = instructions.slice(instructions.indexOf(resultMove) + 1, startIndex).filter((candidate) => uncertainControlFlow(candidate, intentRegister));
    const verified = Boolean(startCall && !overwrites.length && !uncertainBranches.length);
    const uncertaintyReason = !startCall ? "START_ACTIVITY_NOT_FOUND" :
      overwrites.length ? "REGISTER_OVERWRITTEN" :
      uncertainBranches.length ? "CONTROL_FLOW_UNKNOWN" : null;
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
      evidence: [instruction, sourceCall, resultMove, nullGuard, ...overwrites, ...uncertainBranches, startCall].filter(Boolean),
      limitations: [
        "The target component and its controllability are not established by this local data-flow relation",
        "An explicit startActivity call does not prove an external attacker can reach that target component",
        ...(uncertaintyReason ? [`Local Intent data-flow is inconclusive: ${uncertaintyReason}`] : []),
      ],
    });
  }
  return relations;
}
