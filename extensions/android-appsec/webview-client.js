const dotted = (descriptor) => descriptor.replace(/^L/, "").replace(/;$/, "").replaceAll("/", ".");

export function parseDexOperands(operands) {
  if (typeof operands !== "string") return { registers: [], target: null };
  const arrow = operands.indexOf("->");
  if (arrow < 0) return { registers: [], target: null };
  const before = operands.slice(0, arrow);
  const registers = before.split(/\s*,\s*/).map((token) => token.trim()).filter(Boolean);
  const owner = registers.length ? registers[registers.length - 1] : null;
  return { registers: registers.slice(0, -1), owner, target: operands.slice(arrow + 2) };
}

function webViewProvenance(instructions, register, beforeOffset) {
  return instructions.find((instruction) => instruction.offset < beforeOffset && (() => {
    if (instruction.opcode === "new-instance") {
      return (instruction.operands || "").match(new RegExp(`^${register},\\s*(Landroid/webkit/WebView;)$`));
    }
    if (["check-cast", "iget-object"].includes(instruction.opcode)) {
      const parts = (instruction.operands || "").split(/\s*,\s*/);
      return parts[0] === register && parts.slice(1).join(", ").includes("Landroid/webkit/WebView;");
    }
    return false;
  })());
}

export function analyzeClientRegistrations(instructions) {
  if (!Array.isArray(instructions)) return [];
  const registrations = [];
  for (const instruction of instructions) {
    if (instruction.opcode !== "new-instance") continue;
    const match = (instruction.operands || "").match(/^(v\d+),\s*(L[\w/$]+;)$/);
    if (!match) continue;
    const [, register, descriptor] = match;
    const clientClass = dotted(descriptor);
    if (!clientClass.endsWith("WebViewClient")) continue;
    const constructor = instructions.find((candidate) => {
      const parsed = parseDexOperands(candidate.operands);
      return /^invoke-direct/.test(candidate.opcode) && parsed.registers.includes(register) && parsed.owner === descriptor && parsed.target === "<init>()V";
    });
    const setCall = instructions.find((candidate) => {
      const parsed = parseDexOperands(candidate.operands);
      return parsed.owner === "Landroid/webkit/WebView;" && parsed.target?.startsWith("setWebViewClient(") && parsed.registers[1] === register;
    });
    const parsedSetCall = setCall ? parseDexOperands(setCall.operands) : null;
    const webViewRegister = parsedSetCall?.registers[0] || null;
    const webViewProof = webViewRegister ? webViewProvenance(instructions, webViewRegister, setCall.offset) : null;
    const clientVerified = Boolean(constructor && setCall);
    const webViewVerified = Boolean(webViewProof);
    registrations.push({
      client_class: clientClass,
      verified: clientVerified && webViewVerified,
      client_instance: {
        register,
        new_instance_offset: instruction.offset,
        constructor_offset: constructor?.offset ?? null,
        verified: clientVerified,
      },
      webview_instance: {
        register: webViewRegister,
        verified: webViewVerified,
        provenance_opcode: webViewProof?.opcode || null,
        provenance_offset: webViewProof?.offset ?? null,
      },
      new_instance_offset: instruction.offset,
      constructor_offset: constructor?.offset ?? null,
      registration_offset: setCall?.offset ?? null,
      register,
      limitations: clientVerified && webViewVerified ? [] : ["Could not verify one WebView receiver and one client instance through construction and setWebViewClient"],
    });
  }
  return registrations;
}

export function registeredClientClassFromHit(hit) {
  const value = hit?.payload?.args?.[0];
  if (typeof value !== "string") return null;
  const className = value.split("@", 1)[0];
  return className.endsWith("WebViewClient") ? className : null;
}
