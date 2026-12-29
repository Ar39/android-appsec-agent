const hitText = (hit) => JSON.stringify(hit);

function canaryMarker(canaryUrl) {
  if (!canaryUrl) return null;
  const url = new URL(canaryUrl);
  return `${url.origin}${url.pathname}?run_id=${url.searchParams.get("run_id")}`;
}

function urlLoadHit(probeResult, canaryUrl) {
  const marker = canaryMarker(canaryUrl);
  return probeResult?.hook_hits?.find((hit) => {
    if (hit?.type !== "hook_invocation" || !/loadUrl/i.test(hit?.payload?.method || "")) return false;
    return !marker || hitText(hit.payload).includes(marker);
  });
}

function methodHit(probeResult, methodPattern) {
  return probeResult?.hook_hits?.find((hit) =>
    hit?.type === "hook_invocation" && methodPattern.test(hit?.payload?.method || ""),
  );
}

function staticEvidence(method, summary) {
  return [{
    kind: "asc_method_reference",
    summary,
    artifact_path: typeof method.source_artifact === "string" ? method.source_artifact : method.artifact_path,
    pointer: `${method.class_name}.${method.method_name}${method.descriptor}`,
  }];
}

function dynamicEvidence(probeResult, hit, summary) {
  const index = probeResult.hook_hits.indexOf(hit);
  return [{
    kind: "frida_hook_hit",
    summary,
    artifact_path: probeResult.artifact_path,
    pointer: `hook_hits[${index}]`,
    probe_id: probeResult.probe_id,
  }];
}

export function untrustedUrlStatus({ observation, probe, result, urlHit }) {
  if (urlHit) return "VULNERABLE";
  if (observation.strict_validation_confirmed && probe.coverage_complete && result?.trigger_status === "success" && result?.hook_status === "installed") {
    return "NOT_VULNERABLE";
  }
  if (result?.status === "BLOCKED" || result?.trigger_status === "blocked") return "BLOCKED";
  if (result?.trigger_status === "success" && ["installed", "partial"].includes(result?.hook_status)) return "NOT_REACHED";
  return "INCONCLUSIVE";
}

export function validateFindings(staticResult, plan, probeResults) {
  const findings = [];
  const byProbe = new Map(probeResults.map((result) => [result.probe_id, result]));
  for (const probe of plan.probes.filter((item) => item.vulnerability_type === "untrusted_webview_url")) {
    const result = byProbe.get(probe.probe_id);
    const method = staticResult.methods.find((item) => item.method_id === probe.static_evidence_refs[0]);
    const hit = urlLoadHit(result, probe.canary_url);
    const status = untrustedUrlStatus({ observation: staticResult.observations.find((item) => item.observation_id === probe.static_evidence_refs[1]), probe, result, urlHit: hit });
    const observedUrl = hit?.payload?.args?.[0] || probe.canary_url;
    const dynamicEvidenceItems = result && hit ? dynamicEvidence(result, hit, `Runtime loadUrl received canary URL ${observedUrl}`) : [];
    findings.push({
      finding_id: `finding_${String(findings.length + 1).padStart(3, "0")}`,
      vulnerability_type: "untrusted_webview_url",
      title: `外部输入驱动的 WebView URL 加载：${probe.target_class}`,
      severity: "HIGH",
      confidence: status === "VULNERABLE" ? "HIGH" : "LOW",
      affected_component: probe.target_class,
      description: status === "VULNERABLE"
        ? "静态代码将 Intent/DeepLink 数据传递到 WebView.loadUrl，运行时又捕获到测试 canary URL，形成静态与动态互证。"
        : "静态分析发现 Intent/DeepLink 到 loadUrl 的候选路径，但本次没有足够运行时证据确认任意 URL 加载。",
      static_evidence: staticEvidence(method, "ASC direct loadUrl reference and Intent source context"),
      dynamic_evidence: dynamicEvidenceItems,
      verification_steps: [
        `使用 ${probe.trigger.type} 触发 ${probe.target_class}`,
        `触发输入：${JSON.stringify(probe.trigger)}`,
        hit ? `Frida 捕获到 canary：${observedUrl}` : "本次未捕获到满足成功标准的 loadUrl canary 调用",
      ],
      limitations: result?.limitations || ["Probe did not execute"],
      status,
      probe_id: probe.probe_id,
    });
  }

  const sslObservations = staticResult.observations.filter((item) => item.type === "webview_ssl_error");
  for (const observation of sslObservations) {
    const method = staticResult.methods.find((item) => item.method_id === observation.method_id);
    const sslProbe = plan.probes.find((item) => item.vulnerability_type === "webview_ssl_error_bypass");
    const result = sslProbe ? byProbe.get(sslProbe.probe_id) : null;
    const proceedHit = result ? methodHit(result, /SslErrorHandler.*proceed|proceed\(/i) : null;
    const clientName = observation.affected_component.split(".").pop();
    const registrationResult = probeResults.find((candidate) => methodHit(candidate, /WebView\.setWebViewClient/i) && hitText(methodHit(candidate, /WebView\.setWebViewClient/i)).includes(clientName));
    const registrationHit = registrationResult ? methodHit(registrationResult, /WebView\.setWebViewClient/i) : null;
    const registered = Object.entries(staticResult.sources).some(([className, source]) =>
      className !== observation.affected_component && source.includes(clientName) && source.includes("setWebViewClient"),
    );
    const status = observation.status === "UNSAFE_STATIC_HANDLER" && registered ? "VULNERABLE" :
      result?.status === "BLOCKED" ? "BLOCKED" : "INCONCLUSIVE";
    findings.push({
      finding_id: `finding_${String(findings.length + 1).padStart(3, "0")}`,
      vulnerability_type: "webview_ssl_error_bypass",
      title: `WebView SSL 错误被忽略：${observation.affected_component}`,
      severity: "HIGH",
      confidence: status === "VULNERABLE" ? "HIGH" : "LOW",
      affected_component: observation.affected_component,
      description: status === "VULNERABLE"
        ? "onReceivedSslError 无条件调用 proceed，且该 WebViewClient 在可达 Activity 中注册；即使本次未触发证书错误，静态代码路径已足以确认不安全处理。"
        : "发现 SSL proceed 调用，但缺少客户端注册或完整可达性证据。",
      static_evidence: staticEvidence(method, "SslErrorHandler.proceed direct reference inside onReceivedSslError"),
      dynamic_evidence: [
        ...(registrationResult && registrationHit ? dynamicEvidence(registrationResult, registrationHit, "Runtime CustomWebViewClient registration observed") : []),
        ...(result && proceedHit ? dynamicEvidence(result, proceedHit, "Runtime SSL error handler proceeded") : []),
      ],
      verification_steps: [
        registrationHit ? "运行时确认 Custom WebViewClient 被注册到 WebView" : (registered ? "源码确认 Custom WebViewClient 被注册到 WebView" : "未充分确认 WebViewClient 注册"),
        proceedHit ? "运行时观察到 SSL proceed" : "运行时未覆盖有效证书错误回调；未据此反判安全",
      ],
      limitations: [
        ...(result?.limitations || []),
        ...(!proceedHit ? ["SSL error runtime path was not reached; dynamic coverage is incomplete."] : []),
      ],
      status,
      probe_id: sslProbe?.probe_id || null,
    });
  }

  for (const observation of staticResult.observations.filter((item) => {
    if (item.type !== "webview_configuration" || !item.enabled_literal_seen) return false;
    const method = staticResult.methods.find((candidate) => candidate.method_id === item.method_id);
    return /AllowUniversalAccessFromFileURLs|AllowFileAccessFromFileURLs/.test(method?.api || "");
  })) {
    const method = staticResult.methods.find((item) => item.method_id === observation.method_id);
    const relatedProbe = plan.probes.find((probe) => probe.target_class === observation.affected_component && probe.vulnerability_type === "untrusted_webview_url");
    const result = relatedProbe ? byProbe.get(relatedProbe.probe_id) : null;
    const configHit = result ? methodHit(result, /setAllow(UniversalAccessFromFileURLs|FileAccessFromFileURLs)/i) : null;
    findings.push({
      finding_id: `finding_${String(findings.length + 1).padStart(3, "0")}`,
      vulnerability_type: "webview_unsafe_file_url_configuration",
      title: `WebView file URL 跨域配置需要进一步利用验证：${observation.affected_component}`,
      severity: "MEDIUM",
      confidence: configHit ? "MEDIUM" : "LOW",
      affected_component: observation.affected_component,
      description: "静态代码出现启用 file URL 访问的配置；该配置本身不足以证明数据可被窃取，因此保持 INCONCLUSIVE。",
      static_evidence: staticEvidence(method, "Enabled WebView file URL configuration"),
      dynamic_evidence: result && configHit ? dynamicEvidence(result, configHit, "Runtime file URL configuration call observed") : [],
      verification_steps: ["需要进一步验证攻击者可控 file:// 内容、JS 执行和跨域读取/exfiltration 条件"],
      limitations: ["V1 未执行任意 file:// 利用或数据 exfiltration；危险配置不直接升级为 VULNERABLE。"],
      status: "INCONCLUSIVE",
      probe_id: relatedProbe?.probe_id || null,
    });
  }

  if (!findings.length) {
    findings.push({
      finding_id: "finding_001",
      vulnerability_type: "webview_coverage",
      title: "未形成可验证的 WebView Finding",
      severity: "INFO", confidence: "LOW", affected_component: staticResult.manifest.package_name,
      description: "ASC 未提供足够的 WebView 候选路径，或没有可执行的 V1 probe。此状态不代表 APK 安全。",
      static_evidence: [{ kind: "asc_summary", summary: "See static WebView indexes", artifact_path: "static/asc/static_findings.json", pointer: "observations" }],
      dynamic_evidence: [], verification_steps: ["Review ASC limitations and skipped components"],
      limitations: ["Empty tool results are not proof of absence."], status: "INCONCLUSIVE",
    });
  }
  return findings;
}
