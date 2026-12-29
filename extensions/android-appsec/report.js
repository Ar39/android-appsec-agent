const STATUS_ORDER = ["VULNERABLE", "NOT_VULNERABLE", "INCONCLUSIVE", "BLOCKED", "NOT_REACHED"];

export function renderReport(manifest, plan, probeResults, findings) {
  const counts = Object.fromEntries(STATUS_ORDER.map((status) => [status, findings.filter((finding) => finding.status === status).length]));
  const lines = [
    "# Android WebView 安全测试报告", "",
    `- **Run ID**: \`${manifest.run_id}\``,
    `- **目标**: \`${manifest.target.package}\``,
    `- **APK SHA256**: \`${manifest.target.apk_sha256}\``,
    `- **设备**: \`${manifest.device.serial}\``,
    `- **Run 状态**: \`${manifest.status}\``,
    `- **创建时间**: ${manifest.created_at}`, "",
    "## 结论概览", "",
    "| 状态 | 数量 |", "|---|---:|",
    ...STATUS_ORDER.map((status) => `| ${status} | ${counts[status]} |`), "",
    "> Hook 未命中不等于安全。INCONCLUSIVE、BLOCKED 和 NOT_REACHED 均需要后续人工或其他路径验证。", "",
    "## Findings", "",
  ];
  for (const finding of findings) {
    lines.push(
      `### ${finding.finding_id}: ${finding.title}`, "",
      `- **类型**: ${finding.vulnerability_type}`,
      `- **状态**: **${finding.status}**`,
      `- **严重度 / 置信度**: ${finding.severity} / ${finding.confidence}`,
      `- **组件**: \`${finding.affected_component}\``, "",
      finding.description, "",
      `**攻击路径**: ${finding.attack_path || "未形成完整攻击路径"}`, "",
      "**验证步骤**", ...finding.verification_steps.map((step) => `- ${step}`), "",
      "**静态证据**", ...(finding.static_evidence.length ? finding.static_evidence.map((item) => `- ${item.summary}: \`${item.artifact_path}\` → \`${item.pointer}\``) : ["- 无"]), "",
      "**动态证据**", ...(finding.dynamic_evidence.length ? finding.dynamic_evidence.map((item) => `- ${item.summary}: \`${item.artifact_path}\` → \`${item.pointer}\``) : ["- 本次无可确认动态命中"]), "",
      "**反证**", ...(finding.counter_evidence?.length ? finding.counter_evidence.map((item) => `- ${item.summary}: \`${item.evidence_id}\``) : ["- 无充分反证"]), "",
      "**覆盖条件**", ...(finding.coverage_conditions?.length ? finding.coverage_conditions.map((item) => `- ${item}`) : ["- 未形成完整覆盖"]), "",
      "**限制**", ...(finding.limitations.length ? finding.limitations.map((item) => `- ${item}`) : ["- 无"]), "",
      "**缺失证据**", ...(finding.missing_evidence?.length ? finding.missing_evidence.map((item) => `- ${item}`) : ["- 未说明"]), "",
    );
  }
  lines.push("## Probe 覆盖", "", "| Probe | 目标 | 触发 | Hook | 消息数 | 进程变化 | 结果 |", "|---|---|---|---|---:|---|---|");
  for (const probe of plan.probes) {
    const result = probeResults.find((item) => item.probe_id === probe.probe_id);
    lines.push(`| ${probe.probe_id} | \`${probe.target_class}\` | ${result?.trigger_status || "not_run"} | ${result?.hook_status || "not_installed"} | ${result?.hook_hits?.length || 0} | ${result?.process_changed ?? "unknown"} | ${result?.status || "BLOCKED"} |`);
  }
  lines.push("", "## 工件追溯", "", "- 静态索引：`static/asc/`", "- 探测计划：`plans/probe_plan.json`", "- Session/Lease：`runtime/sessions/`", "- Probe 原始结果：`runtime/probes/`", "- Frida 原始返回：`runtime/frida/`", "- Finding 数据：`findings/findings.json`", "- Planner 日志：`logs/planner.jsonl`", "", "## 范围限制", "", "V1 只覆盖由静态证据派生的 Activity、DeepLink 和受限 Intent 路径，不执行任意 UI 探索、复杂登录、任意 Frida 脚本或所有 Android 漏洞类型。WebView renderer、动态加载、反射和未触发路径可能未被覆盖。", "");
  return lines.join("\n");
}
