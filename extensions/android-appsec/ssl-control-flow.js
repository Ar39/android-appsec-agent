export const SSL_CONTROL_FLOW_STATES = Object.freeze([
  "UNCONDITIONAL_PROCEED",
  "CONDITIONAL_PROCEED",
  "CONDITIONAL_CANCEL",
  "CANCEL_ONLY",
  "MIXED_HANDLING",
  "CONTROL_FLOW_UNKNOWN",
  "CALLBACK_NOT_FOUND",
]);

const CONDITIONAL = /^if-/;
const INVOKE = /^invoke-/;

function branchTarget(instruction, offsetUnit) {
  const match = (instruction.operands || "").match(/([+-])([0-9a-fA-F]+)h(?:\s|$)/);
  if (!match) return null;
  const codeUnitDelta = Number.parseInt(match[2], 16) * (match[1] === "-" ? -1 : 1);
  const unit = instruction.offset_unit || offsetUnit;
  if (unit === "byte") return instruction.offset + codeUnitDelta * 2;
  if (unit === "code_unit") return instruction.offset + codeUnitDelta;
  return null;
}

function buildControlFlow(instructions, offsetUnit) {
  const ordered = [...instructions].sort((a, b) => a.offset - b.offset);
  const offsets = new Set(ordered.map((instruction) => instruction.offset));
  if (offsets.size !== ordered.length) return { error: "Duplicate instruction offsets in ASC output" };
  const edges = new Map();
  const helperCalls = [];
  for (const [index, instruction] of ordered.entries()) {
    const next = ordered[index + 1]?.offset;
    const outgoing = [];
    if (CONDITIONAL.test(instruction.opcode)) {
      const target = branchTarget(instruction, offsetUnit);
      if (target === null || next === undefined) return { error: `Cannot resolve conditional branch at offset ${instruction.offset}` };
      outgoing.push({ target, outcome: "TRUE" }, { target: next, outcome: "FALSE" });
      const predicate = ordered.slice(Math.max(0, index - 3, 0), index).reverse().find((candidate) => INVOKE.test(candidate.opcode));
      if (predicate && !/SslErrorHandler;->/.test(predicate.operands || "")) {
        helperCalls.push({ offset: predicate.offset, operands: predicate.operands, branch_offset: instruction.offset });
      }
    } else if (/^goto(\/16|\/32)?$/.test(instruction.opcode)) {
      const target = branchTarget(instruction, offsetUnit);
      if (target === null) return { error: `Cannot resolve goto at offset ${instruction.offset}` };
      outgoing.push({ target, outcome: "GOTO" });
    } else if (/^(packed-switch|sparse-switch|throw)/.test(instruction.opcode)) {
      return { error: `Unsupported control flow opcode ${instruction.opcode} at offset ${instruction.offset}` };
    } else if (!/^return/.test(instruction.opcode) && next !== undefined) {
      outgoing.push({ target: next, outcome: "NEXT" });
    }
    for (const edge of outgoing) {
      if (!offsets.has(edge.target)) return { error: `Branch target ${edge.target} from offset ${instruction.offset} is not an instruction` };
    }
    edges.set(instruction.offset, outgoing);
  }
  return { ordered, edges, helperCalls };
}

function sinkKind(instruction) {
  if (/SslErrorHandler;->proceed\(\)V/.test(instruction.operands || "")) return "PROCEED";
  if (/SslErrorHandler;->cancel\(\)V/.test(instruction.operands || "")) return "CANCEL";
  return null;
}

function handlerRegisters(instructions) {
  return new Set(instructions.filter((instruction) => sinkKind(instruction)).map((instruction) => (instruction.operands.split(",")[0] || "").trim()));
}

function enumeratePaths(graph, registers) {
  const [entry] = graph.ordered;
  if (!entry) return { error: "No instructions in callback" };
  const paths = [];
  const maxDepth = graph.ordered.length + 2;
  function walk(offset, conditions, seen, sinks) {
    if (paths.length > 64) throw new Error("Control flow has too many paths");
    if (seen.has(offset) || conditions.length > maxDepth) throw new Error("Control flow contains an unresolved loop");
    const instruction = graph.ordered.find((item) => item.offset === offset);
    if (!instruction) throw new Error(`Missing instruction at offset ${offset}`);
    const kind = sinkKind(instruction);
    const nextSinks = kind ? [...sinks, { kind, offset }] : sinks;
    const outgoing = graph.edges.get(offset) || [];
    if (!outgoing.length) {
      paths.push({ conditions, sinks: nextSinks, terminal_offset: offset });
      return;
    }
    const nextSeen = new Set(seen).add(offset);
    for (const edge of outgoing) {
      const conditional = ["TRUE", "FALSE"].includes(edge.outcome) ? [{
        offset, opcode: instruction.opcode, operands: instruction.operands, outcome: edge.outcome,
        null_guard: ["if-eqz", "if-nez"].includes(instruction.opcode) && registers.has((instruction.operands.split(",")[0] || "").trim()),
      }] : [];
      walk(edge.target, [...conditions, ...conditional], nextSeen, nextSinks);
    }
  }
  try {
    walk(entry.offset, [], new Set(), []);
    return { paths };
  } catch (error) {
    return { error: error.message };
  }
}

function handlerState(condition) {
  if (!condition.null_guard) return "NOT_APPLICABLE";
  if (condition.opcode === "if-eqz") return condition.outcome === "TRUE" ? "NULL" : "NON_NULL";
  if (condition.opcode === "if-nez") return condition.outcome === "TRUE" ? "NON_NULL" : "NULL";
  return "UNKNOWN";
}

function nullGuardOutcomeIsValid(paths, kind) {
  return paths.every((path) => {
    if (!path.conditions.length) return true;
    const states = path.conditions.map(handlerState);
    const hasSink = path.sinks.some((sink) => sink.kind === kind);
    if (hasSink) return states.includes("NON_NULL") && states.every((state) => state !== "NULL");
    return states.every((state) => state === "NULL");
  });
}

export function classifySslControlFlow({ callbackFound = true, instructions, error, offsetUnit = "byte" } = {}) {
  if (!callbackFound) return { state: "CALLBACK_NOT_FOUND", evidence: [], limitations: ["ASC did not find the exact onReceivedSslError callback"] };
  if (!Array.isArray(instructions) || !instructions.length || instructions.some((item) => !Number.isInteger(item.offset) || !item.opcode)) {
    return { state: "CONTROL_FLOW_UNKNOWN", evidence: [], limitations: [error || "ASC method disassembly is missing or malformed"] };
  }
  const registers = handlerRegisters(instructions);
  const graph = buildControlFlow(instructions, offsetUnit);
  if (graph.error) return { state: "CONTROL_FLOW_UNKNOWN", evidence: [], limitations: [graph.error] };
  const enumerated = enumeratePaths(graph, registers);
  if (enumerated.error) return { state: "CONTROL_FLOW_UNKNOWN", evidence: [], limitations: [enumerated.error] };
  const paths = enumerated.paths;
  const sinkInvocations = instructions.filter((instruction) => sinkKind(instruction));
  const evidence = sinkInvocations.map((instruction) => ({ offset: instruction.offset, opcode: instruction.opcode, operands: instruction.operands }));
  const proceedPaths = paths.filter((path) => path.sinks.some((sink) => sink.kind === "PROCEED"));
  const cancelPaths = paths.filter((path) => path.sinks.some((sink) => sink.kind === "CANCEL"));
  const base = {
    offset_unit: offsetUnit,
    evidence,
    basic_blocks: graph.ordered.map((instruction) => ({ offset: instruction.offset, outgoing: graph.edges.get(instruction.offset) || [] })),
    paths,
    proceed_offsets: sinkInvocations.filter((instruction) => sinkKind(instruction) === "PROCEED").map((instruction) => instruction.offset),
    cancel_offsets: sinkInvocations.filter((instruction) => sinkKind(instruction) === "CANCEL").map((instruction) => instruction.offset),
    unresolved_helper_calls: graph.helperCalls,
    limitations: graph.helperCalls.length ? ["Conditional predicate helper behavior is not verified by DEX control-flow analysis"] : [],
  };
  if (!proceedPaths.length && !cancelPaths.length) return { ...base, state: "CONTROL_FLOW_UNKNOWN", limitations: [...base.limitations, "No proceed/cancel invocation is reachable from the callback entry"] };
  if (proceedPaths.length && cancelPaths.length) return { ...base, state: "MIXED_HANDLING", limitations: [...base.limitations, "Different control-flow paths invoke proceed and cancel"] };
  const [kind, matchingPaths] = proceedPaths.length ? ["PROCEED", proceedPaths] : ["CANCEL", cancelPaths];
  const everyPathHasSink = paths.every((path) => path.sinks.some((sink) => sink.kind === kind));
  const onlyNullGuards = paths.every((path) => path.conditions.every((condition) => condition.null_guard));
  const nullGuardDirectionVerified = onlyNullGuards && nullGuardOutcomeIsValid(paths, kind);
  let state;
  if ((everyPathHasSink && (!onlyNullGuards || nullGuardDirectionVerified)) || (!everyPathHasSink && onlyNullGuards && nullGuardDirectionVerified)) state = kind === "PROCEED" ? "UNCONDITIONAL_PROCEED" : "CANCEL_ONLY";
  else state = kind === "PROCEED" ? "CONDITIONAL_PROCEED" : "CONDITIONAL_CANCEL";
  return {
    ...base,
    state,
    null_guard_only: onlyNullGuards && paths.some((path) => path.conditions.length),
    null_guard_direction_verified: nullGuardDirectionVerified,
    all_terminal_paths_reach_sink: everyPathHasSink,
    limitations: [
      ...base.limitations,
      ...(state.startsWith("CONDITIONAL") ? ["Sink reachability depends on non-null-guard control-flow conditions"] : []),
    ],
  };
}
