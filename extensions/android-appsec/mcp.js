import fs from "node:fs";
import os from "node:os";
import path from "node:path";
function isCallToolResult(value) {
  return Boolean(value) && typeof value === "object" && Array.isArray(value.content)
    && (value.isError !== undefined || "structuredContent" in value);
}

// Pi wraps MCP tool execution as { toolCall, result }, and the MCP CallToolResult
// may be nested again under result.structuredContent. Descend to the innermost
// CallToolResult so callers can inspect content/structuredContent/isError reliably.
export function mcpCallResult(raw) {
  let current = raw;
  for (let depth = 0; depth < 6; depth++) {
    if (!current || typeof current !== "object") break;
    if (current.result && typeof current.result === "object"
      && (current.toolCall || isCallToolResult(current.result) || current.result.details)) {
      current = current.result;
      continue;
    }
    if (isCallToolResult(current) && isCallToolResult(current.structuredContent)) {
      current = current.structuredContent;
      continue;
    }
    break;
  }
  return current;
}

export function mcpResultError(raw) {
  const result = mcpCallResult(raw);
  return Boolean(result?.isError) || Boolean(raw?.isError);
}

export function mcpResultText(raw) {
  const result = mcpCallResult(raw);
  const fromResult = Array.isArray(result?.content)
    ? result.content.map((item) => item?.text || "").filter(Boolean).join("\n")
    : "";
  if (fromResult) return fromResult;
  return Array.isArray(raw?.content)
    ? raw.content.map((item) => item?.text || "").filter(Boolean).join("\n")
    : "";
}

export class McpCallError extends Error {
  constructor(tool, raw) {
    const text = mcpResultText(raw) || "MCP tool failed";
    super(`${tool}: ${text}`);
    this.tool = tool;
    this.raw = raw;
  }
}

export function structuredResult(raw) {
  const result = mcpCallResult(raw);
  if (!result || typeof result !== "object") return {};
  if (result.structuredContent !== undefined) {
    const structured = result.structuredContent;
    if (isCallToolResult(structured)) return structuredResult(structured);
    return structured;
  }
  if (result.details?.structuredContent !== undefined) return result.details.structuredContent;
  if (result.details && Object.keys(result.details).length) return result.details;
  const text = Array.isArray(result.content)
    ? result.content.find((item) => item?.type === "text")?.text
    : undefined;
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
  const exactMatches = aliases.map((alias) => canonicalMcpToolName(server, tool, alias)).filter((candidate) => names.includes(candidate));
  if (exactMatches.length > 1) throw new Error(`Ambiguous MCP registration for ${server}.${tool}: ${exactMatches.join(",")}`);
  if (exactMatches.length === 1) return exactMatches[0];
  const suffixMatches = names.filter((name) => name.endsWith(`__${tool}`));
  const serverHint = server === "asc" ? "asc" : "frida";
  const matches = suffixMatches.filter((name) => name.includes(serverHint));
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) throw new Error(`Ambiguous MCP registration for ${server}.${tool}: ${matches.join(",")}`);
  throw new Error(`MCP tool is not registered in this Pi session: ${server}.${tool}; candidates=${aliases.map((alias) => canonicalMcpToolName(server, tool, alias)).join(",")}`);
}

export function readMcpConfiguration(projectRoot, homeDir = os.homedir()) {
  const errors = [];
  const read = (filePath) => {
    if (!fs.existsSync(filePath)) return {};
    try {
      const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
      return parsed.mcpServers || {};
    } catch (error) {
      errors.push(`${filePath}: ${error.message}`);
      return {};
    }
  };
  const userPath = path.join(homeDir, ".pi", "agent", "mcp.json");
  const projectPath = path.join(projectRoot, ".pi", "mcp.json");
  const user = read(userPath);
  const project = read(projectPath);
  const servers = {};
  for (const [name, config] of Object.entries(user)) {
    if (config && typeof config === "object" && config.enabled !== false && (config.command || config.url)) {
      servers[name] = { source: userPath, config };
    }
  }
  for (const [name, config] of Object.entries(project)) {
    if (!config || typeof config !== "object") {
      errors.push(`${projectPath}: ${name} is not an object`);
      continue;
    }
    if (config.enabled === false) {
      delete servers[name];
      continue;
    }
    const merged = { ...(servers[name]?.config || {}), ...config };
    if (merged.command || merged.url) servers[name] = { source: projectPath, config: merged };
    else errors.push(`${projectPath}: ${name} has no command or URL after configuration merge`);
  }
  return { servers, errors, sources: { user: userPath, project: projectPath } };
}

export function diagnoseMcpCompatibility(availableTools, configuration = null) {
  const names = toolNames(availableTools);
  const result = { asc: {}, frida: {}, compatibility: { status: "PASS", missing_tools: [], reasons: [], suggestions: [] } };
  for (const server of ["asc", "frida"]) {
    const aliases = SERVER_ALIASES[server];
    const configuredEntries = configuration ? aliases.filter((alias) => configuration.servers[alias]) : [];
    const configured = configuration ? configuredEntries.length > 0 : null;
    const resolved = {};
    const missing = [];
    for (const tool of REQUIRED_TOOLS[server]) {
      try { resolved[tool] = resolveMcpToolName(server, tool, names); }
      catch (error) { missing.push({ tool, reason: error.message }); }
    }
    const registered = Object.keys(resolved).length > 0;
    const resolvedAll = registered && missing.length === 0;
    const available = configured === true && resolvedAll;
    const hint = server === "asc" ? "asc" : "frida";
    const reasons = [];
    const suggestions = [];
    if (configured === null) reasons.push("No MCP configuration evidence was provided");
    if (configured === false) reasons.push(`No enabled ${aliases.join("/")} server exists in user/project mcp.json`);
    if (!registered) reasons.push("Pi has not registered any matching tools; check server startup and pending namespace failures");
    if (missing.length) reasons.push(`Unresolved required tools: ${missing.map((item) => item.tool).join(", ")}`);
    if (configured !== true) suggestions.push(`Add and enable a valid ${aliases[0]} MCP configuration`);
    if (!registered) suggestions.push("Check MCP process startup, Pi logs and pending namespace errors");
    if (missing.length) suggestions.push("Verify server version/capabilities and required tool registration");
    result[server] = {
      configured,
      configuration_sources: configuredEntries.map((alias) => configuration.servers[alias].source),
      registered,
      resolved: resolvedAll,
      available,
      available_tools: names.filter((name) => name.startsWith("mcp__") && name.includes(hint)),
      resolved_required_tools: resolved,
      missing_tools: missing,
      reasons,
      suggestions,
      actual_call_status: "NOT_ATTEMPTED",
    };
    result.compatibility.missing_tools.push(...missing.map((item) => `${server}.${item.tool}`));
    if (configured !== true) result.compatibility.missing_tools.push(`${server}.configuration`);
    result.compatibility.reasons.push(...reasons.map((reason) => `${server}: ${reason}`));
    result.compatibility.suggestions.push(...suggestions.map((suggestion) => `${server}: ${suggestion}`));
  }
  if (!result.asc.available || !result.frida.available) result.compatibility.status = "BLOCKED";
  return result;
}

export function assertMcpCompatibility(availableTools, configuration = null) {
  const diagnostic = diagnoseMcpCompatibility(availableTools, configuration);
  if (diagnostic.compatibility.status === "BLOCKED") {
    const error = new Error(`MCP compatibility BLOCKED: ${[...diagnostic.compatibility.missing_tools, ...diagnostic.compatibility.reasons].join("; ")}`);
    error.code = "MCP_COMPATIBILITY_BLOCKED";
    error.details = diagnostic;
    throw error;
  }
  return diagnostic;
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

  compatibility(configuration = null) {
    return diagnoseMcpCompatibility(this.availableTools, configuration || readMcpConfiguration(this.ctx.cwd));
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
      const isError = mcpResultError(raw);
      const outputPath = artifactPath || `${server === "asc" ? "static/asc/raw" : "runtime/frida"}/${callId}.json`;
      this.store.writeJson(outputPath, { call_id: callId, tool: name, args, is_error: isError, raw_result: raw }, name);
      this.store.log("mcp_call_end", { call_id: callId, tool: name, is_error: isError, artifact_path: outputPath });
      if (isError && !options.allowError) throw new McpCallError(name, raw);
      return { raw, data: structuredResult(raw), artifact_path: outputPath, is_error: isError };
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
