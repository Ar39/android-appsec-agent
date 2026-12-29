export class McpCallError extends Error {
  constructor(tool, raw) {
    const text = raw?.content?.map((item) => item.text || "").join("\n") || "MCP tool failed";
    super(`${tool}: ${text}`);
    this.tool = tool;
    this.raw = raw;
  }
}

export function structuredResult(raw) {
  if (raw?.structuredContent !== undefined) return raw.structuredContent;
  if (raw?.details?.structuredContent !== undefined) return raw.details.structuredContent;
  if (raw?.details && Object.keys(raw.details).length) return raw.details;
  const text = raw?.content?.find((item) => item.type === "text")?.text;
  if (text) {
    try { return JSON.parse(text); } catch { return { text }; }
  }
  return {};
}

const SERVER_ALIASES = {
  asc: ["asc-mcp", "asc"],
  frida: ["frida-mobile-mcp", "frida"],
};

const REQUIRED_TOOLS = {
  asc: ["load_artifact", "close_artifact", "apk_get_summary", "apk_get_manifest", "apk_list_classes", "apk_find_method_references", "apk_get_class_source", "apk_disassemble_method", "apk_get_call_graph"],
  frida: ["list_devices", "list_processes", "attach_process", "spawn_process", "resume_process", "hook_method", "get_messages", "get_status", "export_evidence_bundle", "detach_session"],
};

const normalize = (value) => value.replace(/[^A-Za-z0-9_]/g, "_");
const toolNames = (availableTools) => (availableTools || []).map((toolInfo) => typeof toolInfo === "string" ? toolInfo : toolInfo.name).filter(Boolean);

export function canonicalMcpToolName(server, tool, alias) {
  const serverName = alias || SERVER_ALIASES[server][0];
  return `mcp__${normalize(serverName)}__${normalize(tool)}`;
}

export function resolveMcpToolName(server, tool, availableTools) {
  const names = toolNames(availableTools);
  const aliases = SERVER_ALIASES[server] || [];
  for (const alias of aliases) {
    const candidate = canonicalMcpToolName(server, tool, alias);
    if (names.includes(candidate)) return candidate;
  }
  const suffixMatches = names.filter((name) => name.endsWith(`__${tool}`));
  const serverHint = server === "asc" ? "asc" : "frida";
  const matches = suffixMatches.filter((name) => name.includes(serverHint));
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) throw new Error(`Ambiguous MCP registration for ${server}.${tool}: ${matches.join(",")}`);
  throw new Error(`MCP tool is not registered in this Pi session: ${server}.${tool}; candidates=${aliases.map((alias) => canonicalMcpToolName(server, tool, alias)).join(",")}`);
}

export function diagnoseMcpCompatibility(availableTools) {
  const names = toolNames(availableTools);
  const result = { configured: { asc: true, frida: true }, asc: {}, frida: {}, compatibility: { status: "PASS", missing_tools: [] } };
  for (const server of ["asc", "frida"]) {
    const resolved = {};
    const missing = [];
    for (const tool of REQUIRED_TOOLS[server]) {
      try { resolved[tool] = resolveMcpToolName(server, tool, names); }
      catch { missing.push(tool); }
    }
    const hint = server === "asc" ? "asc" : "frida";
    result[server] = {
      configured: true,
      registered: Object.keys(resolved).length > 0,
      available_tools: names.filter((name) => name.startsWith("mcp__") && name.includes(hint)),
      resolved_required_tools: resolved,
      missing_tools: missing,
    };
    result.compatibility.missing_tools.push(...missing.map((tool) => `${server}.${tool}`));
  }
  if (result.compatibility.missing_tools.length) result.compatibility.status = "BLOCKED";
  return result;
}

export async function waitForMcpNamespaces(pi, signal, timeoutMs = 60_000) {
  const pending = pi.getPendingNamespaces?.() || [];
  if (!pending.length) return;
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`MCP namespace registration timeout after ${timeoutMs}ms`)), timeoutMs);
  });
  const abort = new Promise((_, reject) => {
    if (signal?.aborted) reject(new Error("MCP namespace wait aborted"));
    signal?.addEventListener("abort", () => reject(new Error("MCP namespace wait aborted")), { once: true });
  });
  try {
    // Pi exposes ready promises for codemode/deferred MCP namespaces. Wait for
    // all registrations (including failures), then let the diagnostics report
    // precisely which tools are missing instead of misreading "connecting".
    await Promise.race([Promise.allSettled(pending.map((entry) => entry.ready)), timeout, abort]);
  } finally {
    clearTimeout(timer);
  }
}

export function assertMcpCompatibility(availableTools) {
  const diagnostic = diagnoseMcpCompatibility(availableTools);
  if (diagnostic.compatibility.status === "BLOCKED") {
    const error = new Error(`MCP compatibility BLOCKED: ${diagnostic.compatibility.missing_tools.join(", ")}`);
    error.code = "MCP_COMPATIBILITY_BLOCKED";
    error.details = diagnostic;
    throw error;
  }
  return diagnostic;
}

const FORBIDDEN_SHORT_TOOLS = new Set(["execute_script", "mobile_action", "drive_coverage", "adb_shell", "write_memory", "inject_library"]);
export function isForbiddenMcpTool(toolName) {
  return [...FORBIDDEN_SHORT_TOOLS].some((tool) => toolName.endsWith(`__${tool}`));
}

export class McpBridge {
  constructor(ctx, store, parentSignal, availableTools = []) {
    this.ctx = ctx;
    this.store = store;
    this.parentSignal = parentSignal;
    this.availableTools = [...availableTools, ...(ctx.tools || [])];
    this.counter = 0;
  }

  toolName(server, tool) {
    return resolveMcpToolName(server, tool, this.availableTools);
  }

  compatibility() {
    return diagnoseMcpCompatibility(this.availableTools);
  }

  async call(server, tool, args, artifactPath, options = {}) {
    const name = this.toolName(server, tool);
    const timeoutMs = options.timeoutMs || 60_000;
    const controller = new AbortController();
    const abort = () => controller.abort(this.parentSignal?.reason);
    if (this.parentSignal?.aborted) abort();
    this.parentSignal?.addEventListener("abort", abort, { once: true });
    const timer = setTimeout(() => controller.abort(new Error(`timeout after ${timeoutMs}ms`)), timeoutMs);
    const callId = `${String(++this.counter).padStart(3, "0")}_${server}_${tool}`;
    this.store.log("mcp_call_start", { call_id: callId, tool: name, args });
    try {
      const raw = await this.ctx.executeTool(name, args, { signal: controller.signal });
      const outputPath = artifactPath || `${server === "asc" ? "static/asc/raw" : "runtime/frida"}/${callId}.json`;
      this.store.writeJson(outputPath, { call_id: callId, tool: name, args, is_error: Boolean(raw?.isError), raw_result: raw }, name);
      this.store.log("mcp_call_end", { call_id: callId, tool: name, is_error: Boolean(raw?.isError), artifact_path: outputPath });
      if (raw?.isError && !options.allowError) throw new McpCallError(name, raw);
      return { raw, data: structuredResult(raw), artifact_path: outputPath, is_error: Boolean(raw?.isError) };
    } catch (error) {
      this.store.log("mcp_call_exception", { call_id: callId, tool: name, error: String(error) });
      const exceptionPath = `${server === "asc" ? "static/asc/raw" : "runtime/frida"}/${callId}_exception.json`;
      this.store.writeJson(exceptionPath, { call_id: callId, tool: name, args, error: String(error) }, name);
      if (options.allowError) return { raw: error.raw || {}, data: {}, artifact_path: exceptionPath, is_error: true, error: String(error) };
      throw error;
    } finally {
      clearTimeout(timer);
      this.parentSignal?.removeEventListener("abort", abort);
    }
  }
}
