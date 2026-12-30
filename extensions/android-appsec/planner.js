import fs from "node:fs";
import path from "node:path";
import { ArtifactStore, sha256File } from "./artifacts.js";
import { McpBridge, assertMcpCompatibility, readMcpConfiguration, waitForMcpNamespaces } from "./mcp.js";
import { SessionRunner, SessionError } from "./session-runner.js";
import { runStaticAnalysis } from "./static-analysis.js";
import { planWithModel, materializeSupplemental } from "./model-planner.js";
import { hookTemplates } from "./template-registry.js";
import { runDynamicProbes } from "./dynamic.js";
import { validateEvidence } from "./evidence-validator.js";
import { analyzeFindingsWithModel, fallbackFindings } from "./finding-analyzer.js";
import { renderReport } from "./report.js";

const MAX_SUPPLEMENTAL_ROUNDS = 1;
const textResult = (text, details, isError = false) => ({
  content: [{ type: "text", text }], details, ...(isError ? { isError: true } : {}),
});

function workflowFinding(manifest, phase, error, blocked = true) {
  return [{
    finding_id: "finding_001",
    finding_candidate_id: "candidate_workflow_coverage",
    vulnerability_type: "webview_analysis_coverage",
    title: `WebView 分析在 ${phase} 受阻`,
    severity: "INFO",
    confidence: "LOW",
    affected_component: manifest.target.package || manifest.target.apk_path,
    description: "工作流未能完成大模型攻击面或 Finding 分析；这不是目标 APK 安全或不安全的结论。",
    attack_path: "Not analyzed",
    status: blocked ? "BLOCKED" : "INCONCLUSIVE",
    finding_status: blocked ? "BLOCKED" : "INCONCLUSIVE",
    static_status: "INCONCLUSIVE",
    dynamic_status: "NOT_RUN",
    static_evidence: [],
    dynamic_evidence: [],
    counter_evidence: [],
    coverage_conditions: [],
    verification_steps: ["检查 manifest、模型调用工件和阶段错误"],
    limitations: [String(error)],
    missing_evidence: ["可用的模型分析结果及后续证据"],
  }];
}

export async function executeWebviewTest(pi, ctx, params, signal, onUpdate) {
  const projectRoot = ctx.cwd;
  const store = ArtifactStore.create(projectRoot);
  const bridge = new McpBridge(ctx, store, signal, pi.getAllTools?.() || []);
  const sessionRunner = new SessionRunner(pi, store);
  const skill = fs.readFileSync(path.join(projectRoot, "skills", "android-webview", "SKILL.md"), "utf8");
  let analysisId;
  let currentPhase = "S0";
  let staticResult;
  let plan = { run_id: store.runId, target_apk: path.resolve(params.apk_path), candidates: [], probes: [], attackSurface: "Not analyzed", uncovered_conditions: [] };
  let probeResults = [];
  let findings = [];
  let validation = { target_identity: { verified: false }, probes: [], evidence_catalog: {}, conflicts: [], coverage_complete: false };
  const progress = (message) => onUpdate?.(textResult(message, { run_id: store.runId, status: "running" }));

  try {
    store.initializeManifest({
      package: params.package_name || null,
      apk_path: path.resolve(params.apk_path),
      apk_sha256: null,
    }, { serial: params.device_serial || "auto" });
    store.setPhase("S0", "running");
    await waitForMcpNamespaces(pi, signal);
    const compatibility = assertMcpCompatibility([...pi.getAllTools?.() || [], ...(ctx.tools || [])], readMcpConfiguration(projectRoot));
    store.writeJson("evidence/mcp-compatibility.json", compatibility, "mcp-compatibility");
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
    if (params.package_name && params.package_name !== packageName) throw new Error(`Requested package ${params.package_name} does not match APK package ${packageName}`);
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
        model: ctx.model ? { provider: ctx.model.provider, id: ctx.model.id, status: "pending" } : { status: "unavailable" },
      },
    });
    store.setPhase("S0", "completed", { package: packageName, serial });

    currentPhase = "S1";
    store.setPhase("S1", "running");
    progress("S1: ASC WebView 静态分析");
    staticResult = await runStaticAnalysis(bridge, store, analysisId);
    staticResult.apk_summary = summary.data;
    store.setPhase("S1", "completed", {
      method_references: staticResult.methods.length,
      call_graph_unavailable: staticResult.callGraphEntries.filter((entry) => entry.status === "UNAVAILABLE").length,
    });

    currentPhase = "S2";
    store.setPhase("S2", "running");
    progress("S2: 大模型分析攻击面并生成 Probe Plan");
    plan = await planWithModel({
      ctx, store, signal, skill,
      templateDocument: { templates: hookTemplates },
      staticResult,
      manifest: store.readJson("manifest.json"),
      targetApk: apkPath,
    });
    store.writeJson("plans/attack_surface.json", {
      run_id: store.runId,
      attack_surface: plan.attackSurface,
      candidates: plan.candidates,
      uncovered_conditions: plan.uncovered_conditions,
      planning_warnings: plan.planning_warnings,
    }, "pi-llm-planner");
    store.writeJson("plans/probe_plan.json", { run_id: store.runId, target_apk: apkPath, probes: plan.probes }, "pi-llm-planner");
    store.setPhase("S2", "completed", { candidate_count: plan.candidates.length, probe_count: plan.probes.length });

    let finalAnalysisComplete = false;
    for (let round = 0; round <= MAX_SUPPLEMENTAL_ROUNDS && !finalAnalysisComplete; round++) {
      const roundProbes = plan.probes.filter((probe) => (probe.supplemental_round || 0) === round && !probeResults.some((result) => result.probe_id === probe.probe_id));
      currentPhase = "S3";
      store.setPhase("S3", "running", { round });
      progress(`S3(round ${round}): 执行 ${roundProbes.length} 个 probes`);
      if (roundProbes.length) {
        const dynamic = await runDynamicProbes({ bridge, sessionRunner, store, serial, packageName, probes: roundProbes, signal, round });
        probeResults.push(...dynamic.results);
        store.updateJson("manifest.json", { tools: { ...store.readJson("manifest.json").tools, frida: { server: "frida-mobile-mcp", status: "called" } } });
      }
      const reached = roundProbes.filter((probe) => probeResults.find((result) => result.probe_id === probe.probe_id)?.status === "REACHED").length;
      store.setPhase("S3", "completed", { round, executed_probes: roundProbes.length, reached_probes: reached });

      currentPhase = "S4";
      store.setPhase("S4", "running", { round });
      progress(`S4(round ${round}): 客观证据验证与大模型 Finding 分析`);
      validation = validateEvidence({ manifest: store.readJson("manifest.json"), staticResult, plan, probeResults, packageName });
      store.writeJson(`evidence/validation_round_${round}.json`, validation, "evidence-validator");
      store.writeJson("evidence/evidence_index.json", { run_id: store.runId, target_identity: validation.target_identity, evidence_catalog: validation.evidence_catalog, conflicts: validation.conflicts }, "evidence-validator");

      try {
        const analysis = await analyzeFindingsWithModel({
          ctx, store, signal, skill, plan, validation, round,
          allowSupplemental: round < MAX_SUPPLEMENTAL_ROUNDS,
        });
        findings = analysis.findings;
        if (analysis.supplementalProbes.length && round < MAX_SUPPLEMENTAL_ROUNDS) {
          const supplemental = materializeSupplemental(plan, analysis.supplementalProbes, staticResult, apkPath, round + 1);
          plan.probes.push(...supplemental.probes);
          store.writeJson(`plans/probe_plan_round_${round + 1}.json`, { run_id: store.runId, target_apk: apkPath, probes: supplemental.probes }, "pi-llm-planner");
          store.log("supplemental_plan_accepted", { round: round + 1, probes: supplemental.probes.map((probe) => ({ probe_id: probe.probe_id, purpose: probe.purpose, missing_evidence: probe.missing_evidence })) });
        } else {
          finalAnalysisComplete = true;
        }
      } catch (error) {
        const blocked = ["MODEL_UNAVAILABLE", "MODEL_CALL_FAILED", "MODEL_ABORTED", "MODEL_TRUNCATED"].includes(error.code);
        findings = fallbackFindings(plan, validation, blocked ? "BLOCKED" : "INCONCLUSIVE", error);
        store.log("finding_analysis_failed_safe", { round, error: String(error), code: error.code });
        finalAnalysisComplete = true;
        store.setPhase("S4", blocked ? "blocked" : "failed", { round, error: String(error) });
      }
      if (finalAnalysisComplete && !findings.length) findings = fallbackFindings(plan, validation, "INCONCLUSIVE", "No findings returned");
      if (finalAnalysisComplete && !store.readJson("manifest.json").phases.S4.error) store.setPhase("S4", "completed", { round, finding_count: findings.length });
    }
    if (!findings.length) {
      findings = [{ ...workflowFinding(store.readJson("manifest.json"), "S4", "模型未返回候选或 Finding；不能据此判定 APK 安全", false), status: "INCONCLUSIVE" }];
    }
    store.writeJson("plans/probe_plan.final.json", { run_id: store.runId, target_apk: apkPath, probes: plan.probes }, "pi-llm-planner");
    store.writeJson("findings/findings.json", { run_id: store.runId, findings }, "pi-llm-finding-analyzer");

    if (analysisId) {
      await bridge.call("asc", "close_artifact", { analysis_id: analysisId }, "static/asc/raw/close.json", { allowError: true });
      analysisId = undefined;
    }
    const hasBlocked = findings.length > 0 && findings.every((finding) => finding.status === "BLOCKED");
    const s4Status = store.readJson("manifest.json").phases.S4.status;
    const finalStatus = s4Status === "failed" ? "failed" : (hasBlocked || s4Status === "blocked" ? "blocked" : "completed");
    store.finish(finalStatus);
    currentPhase = "REPORT";
    store.setPhase("REPORT", "running");
    store.writeText("report/report.md", renderReport(store.readJson("manifest.json"), plan, probeResults, findings));
    store.setPhase("REPORT", "completed");
    const counts = Object.fromEntries(["VULNERABLE", "NOT_VULNERABLE", "INCONCLUSIVE", "BLOCKED", "NOT_REACHED"].map((status) => [status, findings.filter((finding) => finding.status === status).length]));
    const details = { run_id: store.runId, report_path: `runs/${store.runId}/report/report.md`, status: finalStatus, finding_counts: counts, probe_count: plan.probes.length, supplemental_rounds: Math.max(0, ...plan.probes.map((probe) => probe.supplemental_round || 0)) };
    return textResult(`WebView 测试已生成报告：${details.report_path}\n状态：${finalStatus}；Findings：${JSON.stringify(counts)}。请查看模型分析、证据和限制。`, details, finalStatus !== "completed");
  } catch (error) {
    const blocked = error instanceof SessionError || error.code?.startsWith("MODEL_") || /device|Frida|lease|APK does not exist|not installed/i.test(String(error));
    store.log("planner_error", { phase: currentPhase, error: String(error), stack: error.stack });
    store.setPhase(currentPhase, blocked ? "blocked" : "failed", { error: String(error) });
    if (analysisId) await bridge.call("asc", "close_artifact", { analysis_id: analysisId }, "static/asc/raw/close_error.json", { allowError: true }).catch(() => {});
    store.finish(blocked ? "blocked" : "failed", { error: String(error), incomplete_phase: currentPhase });
    if (!findings.length) findings = workflowFinding(store.readJson("manifest.json"), currentPhase, error, blocked);
    store.writeJson("findings/findings.json", { run_id: store.runId, findings }, "pi-planner");
    const report = renderReport(store.readJson("manifest.json"), plan, probeResults, findings);
    store.writeText("report/report.md", `# 运行未完成\n\n- 阶段：${currentPhase}\n- 状态：${store.readJson("manifest.json").status}\n- 错误：${String(error)}\n\n不得将本次运行解释为动态测试或模型分析通过。\n\n${report}`);
    store.setPhase("REPORT", "completed");
    const details = { run_id: store.runId, report_path: `runs/${store.runId}/report/report.md`, status: store.readJson("manifest.json").status, error: String(error), incomplete_phase: currentPhase };
    return textResult(`WebView 测试在 ${currentPhase} ${details.status}：${String(error)}\n报告：${details.report_path}`, details, true);
  } finally {
    store.close();
  }
}
