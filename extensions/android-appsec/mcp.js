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

export function canonicalMcpToolName(server, tool) {
  const serverName = server === "asc" ? "asc-mcp" : "frida-mobile-mcp";
  const normalize = (value) => value.replace(/[^A-Za-z0-9_]/g, "_");
  return `mcp__${normalize(serverName)}__${normalize(tool)}`;
}

export function resolveMcpToolName(server, tool, availableTools) {
  const names = (availableTools || []).map((toolInfo) => typeof toolInfo === "string" ? toolInfo : toolInfo.name).filter(Boolean);
  const canonical = canonicalMcpToolName(server, tool);
  if (!names.length || names.includes(canonical)) return canonical;
  const serverHint = server === "asc" ? "asc" : "frida";
  const matches = names.filter((name) => name.endsWith(`__${tool}`) && name.includes(serverHint));
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) throw new Error(`Ambiguous MCP registration for ${server}.${tool}: ${matches.join(",")}`);
  throw new Error(`MCP tool is not registered in this Pi session: ${canonical}`);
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
