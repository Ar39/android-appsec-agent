// Live-device verification only. Production uses Pi Extension ctx.executeTool;
// this harness supplies the same interface with Pi's own MCP SDK because the
// configured LLM endpoint is unavailable. It never fabricates tool results.
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { executeWebviewTest } from "../extensions/android-appsec/planner.js";
import { canonicalMcpToolName } from "../extensions/android-appsec/mcp.js";
import { runExecutorFixture } from "./executor-fixture-live.mjs";

const projectRoot = process.cwd();
const managedRoot = process.env.PI_MANAGED_INSTALL_ROOT || path.join(os.homedir(), ".pi", "agent", "install");
const version = fs.readFileSync(path.join(managedRoot, "current-version"), "utf8").trim();
const mcpModule = path.join(managedRoot, "releases", version, "node_modules", "@earendil-works", "pi-mcp", "dist", "index.js");
const { McpClient, StdioTransport } = await import(pathToFileURL(mcpModule));

function startClient(name) {
  const client = new McpClient({ name: "android-appsec-live-verification", version: "0.1.0" });
  const config = name === "asc" ? {
    command: "asc-mcp",
    env: { ...process.env, ASC_MCP_ALLOWED_ROOTS: projectRoot },
  } : {
    command: "frida-mobile-mcp",
    env: { ...process.env, FRIDA_MCP_ALLOW_CUSTOM_SCRIPTS: "0" },
  };
  return client.connect(new StdioTransport({ command: config.command, env: config.env, cwd: projectRoot })).then(() => client);
}

const [asc, frida] = await Promise.all([startClient("asc"), startClient("frida")]);
const [ascTools, fridaTools] = await Promise.all([asc.listTools(), frida.listTools()]);
const registry = new Map();
for (const [server, client, tools] of [["asc", asc, ascTools], ["frida", frida, fridaTools]]) {
  for (const tool of tools) registry.set(canonicalMcpToolName(server, tool.name), { client, shortName: tool.name });
}
const availableTools = [...registry.keys()].map((name) => ({ name }));
const ctx = {
  cwd: projectRoot,
  tools: availableTools,
  async executeTool(name, args, options = {}) {
    const target = registry.get(name);
    if (!target) return { isError: true, content: [{ type: "text", text: `Unknown tool ${name}` }] };
    if (options.signal?.aborted) return { isError: true, content: [{ type: "text", text: `Aborted ${name}` }] };
    return target.client.callTool(target.shortName, args);
  },
};
const pi = {
  getAllTools() { return availableTools; },
  exec(command, args, options = {}) {
    return new Promise((resolve) => {
      const child = execFile(command, args, {
        cwd: options.cwd,
        timeout: options.timeout,
        maxBuffer: options.maxBuffer,
        signal: options.signal,
        windowsHide: true,
      }, (error, stdout, stderr) => {
        resolve({
          stdout, stderr,
          code: error ? (typeof error.code === "number" ? error.code : 1) : 0,
          killed: Boolean(error?.killed), truncated: Boolean(error?.code === "ERR_OUT_OF_RANGE"),
        });
      });
      child.on("error", (error) => resolve({ stdout: "", stderr: String(error), code: 1, killed: false, truncated: false }));
    });
  },
};
const abort = new AbortController();
const events = [];
try {
  const result = process.env.APPSEC_EXECUTOR_FIXTURE === "1" ? await runExecutorFixture(pi, ctx) : await executeWebviewTest(pi, ctx, {
    apk_path: path.join(projectRoot, "InsecureShop.apk"),
    device_serial: "9B071FFBA005TL",
    package_name: "com.insecureshop",
    detection_type: "webview",
  }, abort.signal, (update) => events.push(update));
  const output = { mode: "LIVE_HARNESS_NOT_LLM_ACCEPTANCE", events, result };
  fs.writeFileSync(path.join(projectRoot, "runs", "live-harness-result.json"), JSON.stringify(output, null, 2));
  console.log(JSON.stringify(output.result?.details || output, null, 2));
  if (output.result?.isError) process.exitCode = 2;
} finally {
  await Promise.allSettled([asc.close(), frida.close()]);
}
