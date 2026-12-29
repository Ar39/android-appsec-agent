import fs from "node:fs";
import path from "node:path";
import { ArtifactStore, sha256File } from "./artifacts.js";
import { McpBridge } from "./mcp.js";
import { SessionRunner, SessionError } from "./session-runner.js";
import { runStaticAnalysis } from "./static-analysis.js";
import { buildProbePlan } from "./planning.js";
import { runDynamicProbes } from "./dynamic.js";
import { validateFindings } from "./validation.js";
import { renderReport } from "./report.js";

const textResult = (text, details, isError = false) => ({
  content: [{ type: "text", text }], details, ...(isError ? { isError: true } : {}),
});

export async function executeWebviewTest(pi, ctx, params, signal, onUpdate) {
  const projectRoot = ctx.cwd;
  const store = ArtifactStore.create(projectRoot);
  const bridge = new McpBridge(ctx, store, signal);
  const sessionRunner = new SessionRunner(pi, store);
  let analysisId;
  let currentPhase = "S0";
  let staticResult;
  let plan = { probes: [], attackSurface: { limitations: [] } };
  let probeResults = [];
  let findings = [];
  const progress = (message) => onUpdate?.(textResult(message, { run_id: store.runId, status: "running" }));

  try {
    store.initializeManifest({
      package: params.package_name || null,
      apk_path: path.resolve(params.apk_path),
      apk_sha256: null,
    }, { serial: params.device_serial || "auto" });
    store.setPhase("S0", "running");
    progress(`S0: 初始化 ${store.runId}`);
    const apkPath = path.resolve(params.apk_path);
    if (!fs.existsSync(apkPath) || !fs.statSync(apkPath).isFile()) throw new Error(`APK does not exist: ${apkPath}`);
    const apkSha256 = sha256File(apkPath);
    store.updateJson("manifest.json", { target: { ...store.readJson("manifest.json").target, apk_sha256: apkSha256 } });

    const loaded = await bridge.call("asc", "load_artifact", { path: apkPath }, "static/asc/raw/s0_load.json", { timeoutMs: 90_000 });
    analysisId = loaded.data.analysis_id;
    if (!analysisId) throw new Error("ASC load_artifact returned no analysis_id");
    const summary = await bridge.call("asc", "apk_get_summary", { analysis_id: analysisId }, "static/asc/raw/s0_summary.json");
    const packageName = summary.data.package_name;
    if (!packageName) throw new Error("ASC did not return the APK package name");
    if (params.package_name && params.package_name !== packageName) {
      throw new Error(`Requested package ${params.package_name} does not match APK package ${packageName}`);
    }
    const discovered = await sessionRunner.discover();
    const serials = discovered.devices.map((device) => device.serial);
    const serial = params.device_serial || (serials.length === 1 ? serials[0] : null);
    if (!serial) throw new Error(`Expected one Android device or an explicit device_serial; found ${serials.length}`);
    if (!serials.includes(serial)) throw new Error(`Requested Android device is not online: ${serial}`);
    const targetCheck = await sessionRunner.checkTarget(serial, packageName);
    if (!targetCheck.installed) throw new Error(`Target package is not installed on ${serial}: ${packageName}`);
    store.updateJson("manifest.json", {
      target: { package: packageName, apk_path: apkPath, apk_sha256: apkSha256 },
      device: { serial },
      tools: {
        asc: { server: "asc-mcp", status: "connected", capabilities: loaded.data.capabilities || [] },
        frida: { server: "frida-mobile-mcp", status: "pending" },
        session_trigger: { version: "0.1.0", status: "connected" },
      },
    });
    store.setPhase("S0", "completed", { package: packageName, serial });

    currentPhase = "S1";
    store.setPhase("S1", "running");
    progress("S1: ASC WebView 静态分析");
    staticResult = await runStaticAnalysis(bridge, store, analysisId);
    store.setPhase("S1", "completed", {
      method_references: staticResult.methods.length,
      call_graph_unavailable: staticResult.callGraphEntries.filter((entry) => entry.status === "UNAVAILABLE").length,
    });

    currentPhase = "S2";
    store.setPhase("S2", "running");
    progress("S2: 生成证据驱动的 Probe Plan");
    plan = buildProbePlan(store.runId, staticResult);
    store.writeJson("plans/attack_surface.json", plan.attackSurface);
    store.writeJson("plans/probe_plan.json", { run_id: store.runId, probes: plan.probes });
    store.setPhase("S2", "completed", { probe_count: plan.probes.length, skipped_count: plan.attackSurface.skipped.length });

    currentPhase = "S3";
    store.setPhase("S3", "running");
    progress(`S3: 执行 ${plan.probes.length} 个动态 probes`);
    let dynamic = { results: [] };
    if (plan.probes.length) {
      dynamic = await runDynamicProbes({ bridge, sessionRunner, store, serial, packageName, probes: plan.probes, signal });
      probeResults = dynamic.results;
      store.updateJson("manifest.json", {
        tools: { ...store.readJson("manifest.json").tools, frida: { server: "frida-mobile-mcp", status: "called" } },
      });
    }
    const reached = probeResults.filter((result) => result.status === "REACHED").length;
    const blocked = probeResults.filter((result) => result.status === "BLOCKED").length;
    store.setPhase("S3", probeResults.length && blocked === probeResults.length ? "blocked" : "completed", {
      reached_probes: reached, blocked_probes: blocked, total_probes: plan.probes.length,
      ...(plan.probes.length === 0 ? { limitation: "No V1 probes could be derived from static evidence." } : {}),
    });

    currentPhase = "S4";
    store.setPhase("S4", "running");
    progress("S4: 关联静态与动态证据");
    findings = validateFindings(staticResult, plan, probeResults);
    store.writeJson("findings/findings.json", { run_id: store.runId, findings });
    store.writeJson("evidence/evidence_index.json", {
      run_id: store.runId,
      findings: findings.map((finding) => ({
        finding_id: finding.finding_id, status: finding.status,
        static_evidence: finding.static_evidence, dynamic_evidence: finding.dynamic_evidence,
      })),
    });
    store.setPhase("S4", "completed", { finding_count: findings.length });

    if (analysisId) {
      await bridge.call("asc", "close_artifact", { analysis_id: analysisId }, "static/asc/raw/close.json", { allowError: true });
      analysisId = undefined;
    }
    const finalStatus = reached > 0 ? "completed" : (plan.probes.length && blocked === plan.probes.length ? "blocked" : "completed_with_limitations");
    store.finish(finalStatus);
    currentPhase = "REPORT";
    store.setPhase("REPORT", "running");
    const manifest = store.readJson("manifest.json");
    const report = renderReport(manifest, plan, probeResults, findings);
    store.writeText("report/report.md", report);
    store.setPhase("REPORT", "completed");
    const counts = Object.fromEntries(["VULNERABLE", "NOT_VULNERABLE", "INCONCLUSIVE", "BLOCKED", "NOT_REACHED"].map((status) => [status, findings.filter((finding) => finding.status === status).length]));
    const details = { run_id: store.runId, report_path: `runs/${store.runId}/report/report.md`, status: finalStatus, finding_counts: counts, probe_count: plan.probes.length, reached_probes: reached };
    return textResult(`WebView 测试已生成报告：${details.report_path}\n状态：${finalStatus}；Findings：${JSON.stringify(counts)}。请查看报告中的证据和限制。`, details, finalStatus === "blocked");
  } catch (error) {
    const blocked = error instanceof SessionError || /device|Frida|lease|APK does not exist|not installed/i.test(String(error));
    store.log("planner_error", { phase: currentPhase, error: String(error), stack: error.stack });
    store.setPhase(currentPhase, blocked ? "blocked" : "failed", { error: String(error) });
    if (analysisId) {
      await bridge.call("asc", "close_artifact", { analysis_id: analysisId }, "static/asc/raw/close_error.json", { allowError: true }).catch(() => {});
    }
    store.finish(blocked ? "blocked" : "failed", { error: String(error), incomplete_phase: currentPhase });
    const manifest = store.readJson("manifest.json");
    if (staticResult && !findings.length) findings = validateFindings(staticResult, plan, probeResults);
    const report = renderReport(manifest, plan, probeResults, findings);
    store.writeText("report/report.md", `# 运行未完成\n\n- 阶段：${currentPhase}\n- 状态：${manifest.status}\n- 错误：${String(error)}\n\n不得将本次运行解释为动态测试通过。\n\n${report}`);
    store.setPhase("REPORT", "completed");
    const details = { run_id: store.runId, report_path: `runs/${store.runId}/report/report.md`, status: manifest.status, error: String(error), incomplete_phase: currentPhase };
    return textResult(`WebView 测试在 ${currentPhase} ${manifest.status}：${String(error)}\n报告：${details.report_path}`, details, true);
  } finally {
    store.close();
  }
}
