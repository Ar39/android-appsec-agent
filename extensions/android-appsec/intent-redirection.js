import { parseDexOperands } from "./webview-client.js";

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
    const nullGuard = instructions.slice(instructions.indexOf(resultMove) + 1, instructions.indexOf(startCall) + 1 || undefined).find((candidate) =>
      ["if-eqz", "if-nez"].includes(candidate.opcode) && (candidate.operands || "").split(",")[0].trim() === intentRegister,
    );
    relations.push({
      extra_key: extraKey,
      source_offset: sourceCall.offset,
      start_offset: startCall?.offset ?? null,
      intent_register: intentRegister,
      null_guard_offset: nullGuard?.offset ?? null,
      target_component: null,
      verified: Boolean(startCall),
      evidence: [instruction, sourceCall, resultMove, nullGuard, startCall].filter(Boolean),
      limitations: [
        "The target component and its controllability are not established by this local data-flow relation",
        "An explicit startActivity call does not prove an external attacker can reach that target component",
      ],
    });
  }
  return relations;
}
