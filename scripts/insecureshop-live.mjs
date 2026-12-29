// Live-device verification only. Production uses Pi Extension ctx.executeTool;
// this harness supplies the same interface with Pi's own MCP SDK because the
// configured LLM endpoint is unavailable. It never fabricates tool results.
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { executeWebviewTest } from "../extensions/android-appsec/planner.js";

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
const clients = { "mcp__asc_mcp__": asc, "mcp__frida_mobile_mcp__": frida };
const ctx = {
  cwd: projectRoot,
  async executeTool(name, args, options = {}) {
    const prefix = Object.keys(clients).find((item) => name.startsWith(item));
    if (!prefix) return { isError: true, content: [{ type: "text", text: `Unknown tool ${name}` }] };
    if (options.signal?.aborted) return { isError: true, content: [{ type: "text", text: `Aborted ${name}` }] };
    return clients[prefix].callTool(name.slice(prefix.length), args);
  },
};
const pi = {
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
  const result = await executeWebviewTest(pi, ctx, {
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
