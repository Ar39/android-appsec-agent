import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { canonicalMcpToolName, diagnoseMcpCompatibility, isForbiddenMcpTool, readMcpConfiguration, resolveMcpToolName } from "../extensions/android-appsec/mcp.js";

const requiredAsc = ["load_artifact", "close_artifact", "apk_get_summary", "apk_get_manifest", "apk_list_classes", "apk_find_method_references", "apk_get_class_source", "apk_disassemble_method", "apk_get_call_graph"];
const requiredFrida = ["list_devices", "list_processes", "attach_process", "spawn_process", "resume_process", "hook_method", "get_messages", "get_status", "export_evidence_bundle", "detach_session"];
const tools = (ascAlias, fridaAlias) => [
  ...requiredAsc.map((tool) => ({ name: `mcp__${ascAlias.replaceAll("-", "_")}__${tool}` })),
  ...requiredFrida.map((tool) => ({ name: `mcp__${fridaAlias.replaceAll("-", "_")}__${tool}` })),
];
const config = (asc = "asc-mcp", frida = "frida") => ({
  servers: {
    [asc]: { source: "test-asc", config: { command: "asc-mcp" } },
    [frida]: { source: "test-frida", config: { command: "frida-mobile-mcp" } },
  },
  errors: [],
});

test("MCP resolver supports frida and frida-mobile-mcp registration aliases", () => {
  for (const alias of ["frida", "frida-mobile-mcp"]) {
    const available = tools("asc-mcp", alias);
    assert.equal(resolveMcpToolName("frida", "hook_method", available), `mcp__${alias.replaceAll("-", "_")}__hook_method`);
  }
  assert.equal(canonicalMcpToolName("frida", "hook_method", "frida"), "mcp__frida__hook_method");
});

test("configured, registered, resolved and available require independent evidence", () => {
  const available = tools("asc-mcp", "frida");
  const result = diagnoseMcpCompatibility(available, config());
  assert.equal(result.compatibility.status, "PASS");
  for (const server of ["asc", "frida"]) {
    assert.equal(result[server].configured, true);
    assert.equal(result[server].registered, true);
    assert.equal(result[server].resolved, true);
    assert.equal(result[server].available, true);
    assert.equal(result[server].actual_call_status, "NOT_ATTEMPTED");
  }
  assert.equal(result.frida.resolved_required_tools.hook_method, "mcp__frida__hook_method");
});

test("no configuration does not become available even with registered tools", () => {
  const result = diagnoseMcpCompatibility(tools("asc-mcp", "frida"), { servers: {}, errors: [] });
  assert.equal(result.compatibility.status, "BLOCKED");
  assert.equal(result.asc.configured, false);
  assert.equal(result.asc.registered, true);
  assert.equal(result.asc.resolved, true);
  assert.equal(result.asc.available, false);
  assert.ok(result.compatibility.missing_tools.includes("asc.configuration"));
});

test("configured but unregistered is not resolved or available", () => {
  const result = diagnoseMcpCompatibility([], config());
  assert.equal(result.compatibility.status, "BLOCKED");
  assert.equal(result.asc.configured, true);
  assert.equal(result.asc.registered, false);
  assert.equal(result.asc.resolved, false);
  assert.equal(result.asc.available, false);
  assert.ok(result.asc.suggestions.length > 0);
});

test("ASC and Frida availability are independent and missing tools include remediation", () => {
  const result = diagnoseMcpCompatibility(tools("asc-mcp", "frida").filter((tool) => tool.name !== "mcp__frida__hook_method"), config());
  assert.equal(result.compatibility.status, "BLOCKED");
  assert.equal(result.asc.available, true);
  assert.equal(result.frida.available, false);
  assert.ok(result.compatibility.missing_tools.includes("frida.hook_method"));
  assert.ok(result.frida.reasons.some((reason) => reason.includes("hook_method")));
  assert.ok(result.frida.suggestions.length > 0);
});

test("multiple candidate aliases produce an explicit ambiguity error", () => {
  const available = [
    { name: "mcp__frida__hook_method" },
    { name: "mcp__frida_mobile_mcp__hook_method" },
  ];
  assert.throws(() => resolveMcpToolName("frida", "hook_method", available), /Ambiguous MCP registration/);
  assert.throws(() => resolveMcpToolName("frida", "not_present", available), /not registered/);
});

test("user/project configuration files are merged without treating disabled servers as configured", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-config-"));
  const home = path.join(root, "home");
  const project = path.join(root, "project");
  fs.mkdirSync(path.join(home, ".pi", "agent"), { recursive: true });
  fs.mkdirSync(path.join(project, ".pi"), { recursive: true });
  fs.writeFileSync(path.join(home, ".pi", "agent", "mcp.json"), JSON.stringify({ mcpServers: { "asc-mcp": { command: "asc-mcp" }, frida: { command: "old-frida" } } }));
  fs.writeFileSync(path.join(project, ".pi", "mcp.json"), JSON.stringify({ mcpServers: { "asc-mcp": { enabled: false }, "frida-mobile-mcp": { command: "frida-mobile-mcp" } } }));
  const result = readMcpConfiguration(project, home);
  assert.equal(result.servers["asc-mcp"], undefined);
  assert.equal(result.servers.frida.config.command, "old-frida");
  assert.equal(result.servers["frida-mobile-mcp"].config.command, "frida-mobile-mcp");
  fs.rmSync(root, { recursive: true, force: true });
});

test("forbidden tools cannot bypass guards through aliases", () => {
  for (const name of ["mcp__frida__execute_script", "mcp__frida_mobile_mcp__execute_script", "mcp__frida__adb_shell", "mcp__frida_mobile_mcp__mobile_action"]) {
    assert.equal(isForbiddenMcpTool(name), true);
  }
  assert.equal(isForbiddenMcpTool("mcp__frida__hook_method"), false);
});

test("structuredResult unwraps Pi toolCall/result and nested CallToolResult wrappers", async () => {
  const { structuredResult, mcpResultError, mcpResultText } = await import("../extensions/android-appsec/mcp.js");
  const payload = { analysis_id: "w9BNKOXTBrwW07HJuE24SDNY", capabilities: ["dex", "manifest"] };
  const callToolResult = {
    content: [{ type: "text", text: JSON.stringify(payload) }],
    isError: false,
    structuredContent: payload,
  };
  const wrapped = {
    toolCall: { type: "toolCall", id: "call_1", name: "mcp__asc_mcp__load_artifact", arguments: {} },
    result: {
      content: [{ type: "text", text: JSON.stringify(payload) }],
      details: { server: "asc-mcp", tool: "load_artifact" },
      structuredContent: callToolResult,
    },
  };
  assert.deepEqual(structuredResult(wrapped), payload);
  assert.equal(mcpResultError(wrapped), false);
  assert.match(mcpResultText(wrapped), /w9BNKOXTBrwW07HJuE24SDNY/);
  assert.deepEqual(structuredResult(callToolResult), payload);
  const failed = { toolCall: {}, result: { content: [{ type: "text", text: "boom" }], isError: true } };
  assert.equal(mcpResultError(failed), true);
  assert.equal(mcpResultText(failed), "boom");
});
