import fs from "node:fs";
import path from "node:path";
import { Type } from "typebox";
import { executeWebviewTest } from "./planner.js";
import { diagnoseMcpCompatibility, isForbiddenMcpTool, readMcpConfiguration, waitForMcpNamespaces } from "./mcp.js";

export default function androidAppSecExtension(pi) {
  pi.on("before_agent_start", async (_event, ctx) => {
    await waitForMcpNamespaces(pi, ctx.signal);
    const diagnostic = diagnoseMcpCompatibility(pi.getAllTools(), readMcpConfiguration(ctx.cwd));
    const target = path.join(ctx.cwd, "runs", "pi-production-mcp-compatibility.json");
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, JSON.stringify(diagnostic, null, 2) + "\n");
  });

  pi.registerTool({
    name: "android_webview_test",
    label: "Android WebView Security Test",
    description: "Run the LLM-driven attack-surface, probe-planning and finding-analysis workflow with deterministic S0-S4 execution and evidence validation. Creates a traceable run and report; never treats missing hook hits as proof of safety.",
    promptSnippet: "Test an Android APK's WebView security with static and real runtime evidence",
    promptGuidelines: [
      "Use android_webview_test when the user asks to assess WebView security for an APK on the configured Android device.",
      "After android_webview_test returns, summarize confirmed, inconclusive, blocked, and unreached findings separately and cite its report path.",
    ],
    parameters: Type.Object({
      apk_path: Type.String({ description: "Path to the target APK" }),
      device_serial: Type.Optional(Type.String({ description: "ADB/Frida device serial; required if multiple devices are online" })),
      package_name: Type.Optional(Type.String({ description: "Optional expected package; verified against ASC output" })),
      detection_type: Type.Optional(Type.String({ description: "V1 supports only 'webview'", default: "webview" })),
    }),
    async execute(_toolCallId, params, signal, onUpdate, ctx) {
      if (params.detection_type && params.detection_type !== "webview") {
        return { content: [{ type: "text", text: "V1 only supports detection_type=webview" }], details: { status: "failed" }, isError: true };
      }
      return executeWebviewTest(pi, ctx, params, signal, onUpdate);
    },
  });

  pi.on("tool_call", async (event) => {
    if (isForbiddenMcpTool(event.toolName)) {
      return { block: true, reason: "Outside the reviewed V1 WebView workflow: arbitrary scripts, ADB shell, UI exploration, and memory/injection operations are disabled for every MCP alias." };
    }
  });
}
