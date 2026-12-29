const dotted = (descriptor) => descriptor.replace(/^L/, "").replace(/;$/, "").replaceAll("/", ".");

export function analyzeClientRegistrations(instructions) {
  if (!Array.isArray(instructions)) return [];
  const registrations = [];
  for (const instruction of instructions) {
    if (instruction.opcode !== "new-instance") continue;
    const match = (instruction.operands || "").match(/^(v\d+),\s*(L[\w/$]+;)/);
    if (!match) continue;
    const [, register, descriptor] = match;
    const clientClass = dotted(descriptor);
    if (!clientClass.endsWith("WebViewClient")) continue;
    const constructor = instructions.find((candidate) => /^invoke-direct/.test(candidate.opcode) && (candidate.operands || "").includes(register) && (candidate.operands || "").includes(`${descriptor}-><init>`));
    const setCall = instructions.find((candidate) => (candidate.operands || "").includes("->setWebViewClient(") && (candidate.operands || "").split(", ").includes(register));
    registrations.push({
      client_class: clientClass,
      verified: Boolean(constructor && setCall),
      new_instance_offset: instruction.offset,
      constructor_offset: constructor?.offset ?? null,
      registration_offset: setCall?.offset ?? null,
      register,
      limitations: constructor && setCall ? [] : ["Could not verify the same client instance from construction to setWebViewClient"],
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
