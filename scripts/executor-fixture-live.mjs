// Real-device Executor integration only. No LLM and no vulnerability verdicts.
import path from "node:path";
import { ArtifactStore, sha256File } from "../extensions/android-appsec/artifacts.js";
import { McpBridge } from "../extensions/android-appsec/mcp.js";
import { SessionRunner } from "../extensions/android-appsec/session-runner.js";
import { runStaticAnalysis } from "../extensions/android-appsec/static-analysis.js";
import { materializeProbePlan } from "../extensions/android-appsec/planning.js";
import { runDynamicProbes } from "../extensions/android-appsec/dynamic.js";
import { validateEvidence } from "../extensions/android-appsec/evidence-validator.js";

export async function runExecutorFixture(pi, ctx) {
  const store = ArtifactStore.create(ctx.cwd);
  const bridge = new McpBridge(ctx, store, undefined, pi.getAllTools());
  const sessionRunner = new SessionRunner(pi, store);
  let analysisId;
  try {
    const apkPath = path.join(ctx.cwd, "InsecureShop.apk");
    const packageName = "com.insecureshop";
    const serial = "9B071FFBA005TL";
    store.initializeManifest({ package: packageName, apk_path: apkPath, apk_sha256: sha256File(apkPath) }, { serial });
    store.updateJson("manifest.json", { test_scope: "REAL_DEVICE_EXECUTOR_FIXTURE_NOT_LLM", tools: { model: { status: "NOT_USED" } } });
    store.setPhase("S0", "running");
    const loaded = await bridge.call("asc", "load_artifact", { path: apkPath }, "static/asc/raw/s0_load.json");
    analysisId = loaded.data.analysis_id;
    const summary = await bridge.call("asc", "apk_get_summary", { analysis_id: analysisId }, "static/asc/raw/s0_summary.json");
    const devices = await sessionRunner.discover();
    if (!devices.devices.some((device) => device.serial === serial)) throw new Error("Fixture device offline");
    const installed = await sessionRunner.checkTarget(serial, packageName);
    if (!installed.installed) throw new Error("Fixture package not installed");
    store.setPhase("S0", "completed");
    store.setPhase("S1", "running");
    const staticResult = await runStaticAnalysis(bridge, store, analysisId);
    staticResult.apk_summary = summary.data;
    store.setPhase("S1", "completed");
    const ref = (key, className) => {
      const method = staticResult.methods.find((item) => item.reference_key === key && item.class_name === className);
      if (!method) throw new Error(`Missing fixture evidence ${key} ${className}`);
      return method.method_id;
    };
    const webViewActivity = "com.insecureshop.WebViewActivity";
    const webView2Activity = "com.insecureshop.WebView2Activity";
    const customClient = "com.insecureshop.util.CustomWebViewClient";
    const candidates = [
      { finding_candidate_id: "candidate_url", vulnerability_type: "executor_url_observation", affected_component: webViewActivity, entry_component: webViewActivity, external_attack_claimed: true, source: "DeepLink url", sink: "loadUrl", attack_path: "fixture only", preconditions: [], static_evidence_refs: [ref("loadUrl", webViewActivity), ref("uriGetQueryParameter", webViewActivity)], manifest_reachability: "PUBLIC" },
      { finding_candidate_id: "candidate_url2", vulnerability_type: "executor_url_observation", affected_component: webView2Activity, entry_component: webView2Activity, external_attack_claimed: true, source: "Intent url extra", sink: "loadUrl", attack_path: "fixture only", preconditions: [], static_evidence_refs: [ref("loadUrl", webView2Activity), ref("bundleGetString", webView2Activity)], manifest_reachability: "PUBLIC" },
      { finding_candidate_id: "candidate_ssl", vulnerability_type: "executor_ssl_observation", affected_component: customClient, entry_component: webViewActivity, external_attack_claimed: true, source: "invalid TLS URL", sink: "SSL callback", attack_path: "fixture only", preconditions: [], static_evidence_refs: [ref("sslProceed", customClient), ref("setWebViewClient", webViewActivity)], manifest_reachability: "PUBLIC" },
    ];
    const probeBase = (candidateId, templateId, staticRef, trigger, canaryProfile) => ({
      finding_candidate_id: candidateId, attack_surface: "executor fixture", source: "fixture input", sink: "fixture observation", attack_path: "fixture only", preconditions: [], static_evidence_refs: templateId === "H03_URL_LOAD" ? [staticRef, ref(candidateId === "candidate_url" ? "uriGetQueryParameter" : "bundleGetString", candidateId === "candidate_url" ? webViewActivity : webView2Activity)] : [staticRef],
      sink_static_evidence_refs: templateId === "H03_URL_LOAD" ? [staticRef] : undefined,
      source_observation: templateId === "H03_URL_LOAD" ? {
        template_id: "H04_URL_SOURCE",
        template_parameters: { methods: [candidateId === "candidate_url" ? "android.net.Uri.getQueryParameter(java.lang.String)" : "android.os.Bundle.getString(java.lang.String)"] },
        static_evidence_refs: [ref(candidateId === "candidate_url" ? "uriGetQueryParameter" : "bundleGetString", candidateId === "candidate_url" ? webViewActivity : webView2Activity)],
      } : undefined,
      template_id: templateId, template_parameters: templateId === "H05_SSL_ERROR" ? { methods: ["android.webkit.SslErrorHandler.proceed()"], static_method_refs: [staticRef] } : { methods: ["android.webkit.WebView.loadUrl(java.lang.String)"] },
      canary_profile: canaryProfile, trigger, expected_evidence: ["structured hook_invocation"], success_criteria: ["objective evidence validation"], coverage_limitations: ["fixture path only"],
    });
    const modelIndependentPlan = {
      attack_surface: "Executor fixture; not LLM attack analysis",
      candidates,
      probes: [
        probeBase("candidate_url", "H03_URL_LOAD", ref("loadUrl", webViewActivity), { type: "deeplink", activity: webViewActivity, value: "insecureshop://com.insecureshop/web?url={{CANARY_URL_ENCODED}}" }, "WEB"),
        probeBase("candidate_url2", "H03_URL_LOAD", ref("loadUrl", webView2Activity), { type: "intent", activity: webView2Activity, action: "com.insecureshop.action.WEBVIEW", string_extras: { url: "{{CANARY_URL}}" } }, "WEB"),
        probeBase("candidate_ssl", "H05_SSL_ERROR", ref("sslProceed", customClient), { type: "deeplink", activity: webViewActivity, value: "insecureshop://com.insecureshop/web?url={{CANARY_URL_ENCODED}}" }, "SSL_SELF_SIGNED"),
      ],
      uncovered_conditions: ["No LLM Finding analysis in this fixture"],
    };
    const plan = materializeProbePlan(modelIndependentPlan, { runId: store.runId, targetApk: apkPath, packageName, staticResult });
    store.setPhase("S2", "completed", { mode: "EXECUTOR_FIXTURE_NOT_LLM" });
    store.writeJson("plans/executor_fixture_plan.json", plan, "executor-fixture");
    store.setPhase("S3", "running");
    const dynamic = await runDynamicProbes({ bridge, sessionRunner, store, serial, packageName, probes: plan.probes, round: 0 });
    const reachedCount = dynamic.results.filter((result) => result.status === "REACHED").length;
    const allBlocked = dynamic.results.length > 0 && dynamic.results.every((result) => result.status === "BLOCKED");
    store.setPhase("S3", allBlocked ? "blocked" : "completed", { reached: reachedCount, blocked: dynamic.results.filter((result) => result.status === "BLOCKED").length });
    store.setPhase("S4", "running");
    const validation = validateEvidence({ manifest: store.readJson("manifest.json"), staticResult, plan, probeResults: dynamic.results, packageName });
    store.writeJson("evidence/executor_validation.json", validation, "evidence-validator");
    store.writeJson("evidence/evidence_index.json", { run_id: store.runId, evidence_catalog: validation.evidence_catalog }, "evidence-validator");
    store.writeJson("findings/findings.json", { run_id: store.runId, findings: [], note: "No LLM Finding Analyzer was run; this fixture makes no vulnerability verdict." }, "executor-fixture");
    store.setPhase("S4", "completed", { mode: "OBJECTIVE_VALIDATION_ONLY" });
    store.finish(allBlocked ? "blocked" : "completed", { test_scope: "REAL_DEVICE_EXECUTOR_FIXTURE_NOT_LLM" });
    const validationSummary = validation.probes.map((probe) => ({ probe_id: probe.probe_id, facts: probe.facts, canary: probe.canary.status, conflicts: probe.conflicts }));
    store.writeText("report/report.md", `# Executor Fixture 真实设备测试\n\n本 run 不调用 LLM，不生成漏洞结论。它只验证新模板执行与客观证据。\n\n\`\`\`json\n${JSON.stringify(validationSummary, null, 2)}\n\`\`\`\n`);
    store.setPhase("REPORT", "completed");
    await bridge.call("asc", "close_artifact", { analysis_id: analysisId }, "static/asc/raw/close.json", { allowError: true });
    analysisId = undefined;
    return { ...(allBlocked ? { isError: true } : {}), content: [{ type: "text", text: allBlocked ? "Executor fixture blocked" : "Executor fixture completed" }], details: { run_id: store.runId, status: allBlocked ? "blocked" : "completed", scope: "REAL_DEVICE_EXECUTOR_FIXTURE_NOT_LLM", summary: validationSummary } };
  } catch (error) {
    store.finish("blocked", { error: String(error), test_scope: "REAL_DEVICE_EXECUTOR_FIXTURE_NOT_LLM" });
    store.setPhase("REPORT", "completed", { error: String(error) });
    return { isError: true, content: [{ type: "text", text: String(error) }], details: { run_id: store.runId, status: "blocked", error: String(error) } };
  } finally {
    if (analysisId) await bridge.call("asc", "close_artifact", { analysis_id: analysisId }, "static/asc/raw/close_error.json", { allowError: true }).catch(() => {});
    store.close();
  }
}
