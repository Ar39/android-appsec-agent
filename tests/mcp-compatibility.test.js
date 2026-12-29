import test from "node:test";
import assert from "node:assert/strict";
import { canonicalMcpToolName, diagnoseMcpCompatibility, isForbiddenMcpTool, resolveMcpToolName } from "../extensions/android-appsec/mcp.js";

const requiredAsc = ["load_artifact", "close_artifact", "apk_get_summary", "apk_get_manifest", "apk_list_classes", "apk_find_method_references", "apk_get_class_source", "apk_disassemble_method", "apk_get_call_graph"];
const requiredFrida = ["list_devices", "list_processes", "attach_process", "spawn_process", "resume_process", "hook_method", "get_messages", "get_status", "export_evidence_bundle", "detach_session"];
const tools = (ascAlias, fridaAlias) => [
  ...requiredAsc.map((tool) => ({ name: `mcp__${ascAlias.replaceAll("-", "_")}__${tool}` })),
  ...requiredFrida.map((tool) => ({ name: `mcp__${fridaAlias.replaceAll("-", "_")}__${tool}` })),
];

test("MCP resolver supports frida and frida-mobile-mcp registration aliases", () => {
  for (const alias of ["frida", "frida-mobile-mcp"]) {
    const available = tools("asc-mcp", alias);
    assert.equal(resolveMcpToolName("frida", "hook_method", available), `mcp__${alias.replaceAll("-", "_")}__hook_method`);
  }
  assert.equal(canonicalMcpToolName("frida", "hook_method", "frida"), "mcp__frida__hook_method");
});

test("MCP compatibility diagnostics report PASS and actual resolved names", () => {
  const result = diagnoseMcpCompatibility(tools("asc-mcp", "frida"));
  assert.equal(result.compatibility.status, "PASS");
  assert.equal(result.asc.registered, true);
  assert.equal(result.frida.registered, true);
  assert.equal(result.frida.resolved_required_tools.hook_method, "mcp__frida__hook_method");
});

test("MCP compatibility diagnostics BLOCK on missing ASC or Frida tools", () => {
  const missingFrida = diagnoseMcpCompatibility(tools("asc-mcp", "frida").filter((tool) => tool.name !== "mcp__frida__hook_method"));
  assert.equal(missingFrida.compatibility.status, "BLOCKED");
  assert.ok(missingFrida.compatibility.missing_tools.includes("frida.hook_method"));
  const missingAsc = diagnoseMcpCompatibility(tools("asc-mcp", "frida").filter((tool) => tool.name !== "mcp__asc_mcp__load_artifact"));
  assert.equal(missingAsc.compatibility.status, "BLOCKED");
  assert.ok(missingAsc.compatibility.missing_tools.includes("asc.load_artifact"));
  assert.throws(() => resolveMcpToolName("frida", "not_present", tools("asc-mcp", "frida")), /not registered/);
});

test("forbidden tools cannot bypass guards through aliases", () => {
  for (const name of ["mcp__frida__execute_script", "mcp__frida_mobile_mcp__execute_script", "mcp__frida__adb_shell", "mcp__frida_mobile_mcp__mobile_action"]) {
    assert.equal(isForbiddenMcpTool(name), true);
  }
  assert.equal(isForbiddenMcpTool("mcp__frida__hook_method"), false);
});
