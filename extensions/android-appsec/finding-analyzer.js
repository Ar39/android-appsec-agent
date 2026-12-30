import { requestModelJson } from "./model-client.js";
import { assertSchema, loadSchemaRegistry } from "./schema.js";

const schemas = loadSchemaRegistry();

function compactValidation(validation) {
  return {
    run_id: validation.run_id,
    target_identity: validation.target_identity,
    probes: validation.probes,
    conflicts: validation.conflicts,
    coverage_complete: validation.coverage_complete,
    evidence_catalog: validation.evidence_catalog,
  };
}

function analysisPrompt(skill, allowSupplemental) {
  return `${skill}\n\n你是 Finding Analyzer，不是工具执行器。根据输入的候选攻击路径、Probe Plan、客观 Evidence Validator 结果和 evidence_catalog 推理漏洞。必须区分风险配置与可利用漏洞，不能仅凭 API 存在或 Hook 命中判漏洞。普通 loadUrl 不是外部输入漏洞；外部 URL 结论必须有严格唯一 Canary 匹配。ADB 启动成功不代表对外可达。SSL proceed 结论必须引用同 onReceivedSslError 方法的 ASC 证据，分析 proceed/cancel 控制流，并分析 client 注册关系。\n\n只返回符合 finding-analysis.schema.json 的单个 JSON 对象，不要 Markdown。每个 finding 必须对应已有 finding_candidate_id，并引用 catalog 中已有 evidence_id。NOT_VULNERABLE 必须有 counter_evidence 和明确 coverage_conditions。证据冲突时保持 INCONCLUSIVE。缺失什么证据必须写入 missing_evidence。\n\n${allowSupplemental ? "如确有必要，最多提出 3 个 supplemental_probes；每个必须说明 purpose、missing_evidence、success_meaning、failure_meaning，并只能使用已注册模板和合法 trigger。没有充分理由就返回空数组。" : "这是最后一轮，supplemental_probes 必须为空数组。"}\n\n输出 Schema：${JSON.stringify(schemas["finding-analysis.schema.json"])}`;
}

function fullEvidence(reference, catalog) {
  const evidence = catalog[reference.evidence_id];
  if (!evidence || evidence.validated === false) throw new Error(`Unknown or invalid evidence_id ${reference.evidence_id}`);
  return { ...evidence, summary: evidence.summary };
}

const SSL_CALLBACK_DESCRIPTOR = "(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V";

function sslStaticAssessment(staticEvidence, candidate) {
  const proceedMethods = staticEvidence.filter((evidence) =>
    evidence.method_level_proceed_verified && evidence.method_name === "onReceivedSslError" && evidence.descriptor === SSL_CALLBACK_DESCRIPTOR,
  );
  const clientClasses = [...new Set(proceedMethods.map((evidence) => evidence.class_name))];
  const clientClass = clientClasses.length === 1 ? clientClasses[0] : null;
  const proceedEvidence = Boolean(clientClass);
  const unconditionalProceed = Boolean(clientClass) && proceedMethods.every((evidence) =>
    evidence.class_name === clientClass && evidence.ssl_control_flow?.state === "UNCONDITIONAL_PROCEED" &&
    !(evidence.ssl_control_flow.unresolved_helper_calls || []).length && (evidence.ssl_control_flow.cancel_offsets || []).length === 0 &&
    evidence.ssl_control_flow.null_guard_direction_verified !== false,
  );
  const registrationEvidence = Boolean(clientClass) && staticEvidence.some((evidence) =>
    evidence.class_name === candidate.entry_component && (evidence.client_registrations || []).some((registration) =>
      registration.verified && registration.webview_instance?.verified && registration.client_instance?.verified && registration.client_class === clientClass,
    ),
  );
  return {
    confirmed: proceedEvidence && unconditionalProceed && registrationEvidence,
    clientClass,
    proceedEvidence,
    unconditionalProceed,
    registrationEvidence,
    proceedScope: proceedMethods.some((evidence) => evidence.ssl_control_flow?.null_guard_only) ? "VALID_NON_NULL_HANDLER" : "ALL_CALLBACK_PATHS",
  };
}

function probeCoverageStatus(probe) {
  if (probe.facts?.full_path_reached) return "FULL_PATH_REACHED";
  const source = probe.facts?.source_reached;
  const sink = probe.facts?.sink_reached;
  if (source && sink) return "SOURCE_AND_SINK_REACHED";
  if (source) return "SOURCE_REACHED";
  if (sink) return "SINK_REACHED";
  return "NOT_REACHED";
}

function probeExecutionStatus(probe) {
  if (probe.error === "Missing probe result") return "NOT_RUN";
  if (probe.facts?.execution_blocked) return "BLOCKED";
  if (probe.facts?.trigger_success === false) return "FAILED";
  return "COMPLETED";
}

export function singleProbeDynamicStatus(probe) {
  const coverage = probeCoverageStatus(probe);
  const execution = probeExecutionStatus(probe);
  if (coverage === "FULL_PATH_REACHED") return execution === "COMPLETED" ? "REACHED" : "PARTIAL_REACHED";
  if (execution === "BLOCKED") return "BLOCKED";
  if (execution === "FAILED") return "FAILED";
  if (coverage === "SOURCE_AND_SINK_REACHED") return "PARTIAL_REACHED";
  return "NOT_REACHED";
}

export function dynamicStatusFor(related) {
  if (!related.length) return "NOT_RUN";
  const states = related.map(singleProbeDynamicStatus);
  if (states.every((status) => status === "REACHED")) return "REACHED";
  if (states.some((status) => ["REACHED", "PARTIAL_REACHED"].includes(status))) return "PARTIAL_REACHED";
  if (states.every((status) => status === "BLOCKED")) return "BLOCKED";
  if (states.some((status) => status === "BLOCKED")) return "PARTIAL_BLOCKED";
  if (states.some((status) => status === "FAILED")) return "PARTIAL_FAILED";
  return "NOT_REACHED";
}

export function probeDynamicStatuses(related) {
  return related.map((probe) => ({
    probe_id: probe.probe_id,
    status: singleProbeDynamicStatus(probe),
    coverage_status: probeCoverageStatus(probe),
    execution_status: probeExecutionStatus(probe),
    source_reached: Boolean(probe.facts?.source_reached),
    sink_reached: Boolean(probe.facts?.sink_reached),
    full_path_reached: Boolean(probe.facts?.full_path_reached),
  }));
}

function candidateProbeValidation(candidateId, validation) {
  return validation.probes.filter((probe) => probe.finding_candidate_id === candidateId);
}

function sanitizeFindings(modelOutput, plan, validation) {
  assertSchema(modelOutput, "finding-analysis.schema.json", schemas, "Finding Analyzer output");
  const candidateMap = new Map(plan.candidates.map((candidate) => [candidate.finding_candidate_id, candidate]));
  const findings = modelOutput.findings.map((finding) => {
    const candidate = candidateMap.get(finding.finding_candidate_id);
    if (!candidate) throw new Error(`Finding references unknown ${finding.finding_candidate_id}`);
    const related = candidateProbeValidation(candidate.finding_candidate_id, validation);
    const relatedConflicts = related.flatMap((probe) => probe.conflicts || []);
    const staticEvidence = finding.static_evidence.map((item) => fullEvidence(item, validation.evidence_catalog));
    const dynamicEvidence = finding.dynamic_evidence.map((item) => fullEvidence(item, validation.evidence_catalog));
    const counterEvidence = finding.counter_evidence.map((item) => fullEvidence(item, validation.evidence_catalog));
    let status = finding.status;
    const downgrades = [];
    if (!validation.target_identity.verified && ["VULNERABLE", "NOT_VULNERABLE"].includes(status)) {
      status = "INCONCLUSIVE";
      downgrades.push("APK identity is not verified");
    }
    if (relatedConflicts.length && ["VULNERABLE", "NOT_VULNERABLE"].includes(status)) {
      status = "INCONCLUSIVE";
      downgrades.push("Evidence associations contain conflicts");
    }
    const canaryValidations = related.map((probe) => {
      const planProbe = plan.probes.find((candidateProbe) => candidateProbe.probe_id === probe.probe_id);
      const externalUrlObservation = candidate.external_attack_claimed && ["H03_URL_LOAD", "H04_URL_SOURCE", "H07_FILE_ACCESS", "H08_JAVASCRIPT_EXECUTION"].includes(planProbe?.template_id);
      return { required: planProbe?.canary_required || externalUrlObservation, canary: probe.canary };
    }).filter((item) => item.required);
    const urlCandidate = /url/i.test(candidate.vulnerability_type);
    if (status === "VULNERABLE" && urlCandidate) {
      const matchedIds = canaryValidations.flatMap((item) => item.canary.matched_hit_ids || []);
      const sourceToLoadConfirmed = related.some((probe) => probe.source_sink_correlation?.status === "CONFIRMED");
      if (!sourceToLoadConfirmed || !matchedIds.length || !dynamicEvidence.some((evidence) => matchedIds.includes(evidence.evidence_id))) {
        status = "INCONCLUSIVE";
        downgrades.push("URL conclusion requires untrusted source evidence, source-to-load association and a cited strict unique Canary match");
      }
    }
    if (status === "VULNERABLE" && candidate.external_attack_claimed && ["NOT_EXPORTED", "NOT_COMPONENT", "UNKNOWN"].includes(candidate.manifest_reachability)) {
      status = "INCONCLUSIVE";
      downgrades.push("External attack path contradicts or lacks Manifest reachability evidence");
    }
    if (status === "VULNERABLE" && candidate.external_attack_claimed && candidate.manifest_reachability === "PERMISSION_PROTECTED" && !candidate.preconditions.some((item) => /permission|权限/i.test(item))) {
      status = "INCONCLUSIVE";
      downgrades.push("Permission-protected external path lacks a permission precondition");
    }
    const sslAssessment = /ssl/i.test(candidate.vulnerability_type) ? sslStaticAssessment(staticEvidence, candidate) : null;
    if (status === "VULNERABLE" && sslAssessment && !sslAssessment.confirmed) {
      status = "INCONCLUSIVE";
      downgrades.push("SSL conclusion requires resolved valid-handler proceed control flow and exact client-class registration evidence");
    }
    let confirmationBasis;
    const externalConstraintsValid = !candidate.external_attack_claimed || (
      !["NOT_EXPORTED", "NOT_COMPONENT", "UNKNOWN"].includes(candidate.manifest_reachability) &&
      (candidate.manifest_reachability !== "PERMISSION_PROTECTED" || candidate.preconditions.some((item) => /permission|权限/i.test(item)))
    );
    if (sslAssessment?.confirmed && status === "INCONCLUSIVE" && validation.target_identity.verified && !relatedConflicts.length && externalConstraintsValid) {
      status = "VULNERABLE";
      confirmationBasis = "STATIC_INDEPENDENT";
      downgrades.push("Static evidence independently confirms the valid-handler proceed path; unreached dynamic callback is not counter-evidence");
    } else if (sslAssessment?.confirmed) {
      confirmationBasis = "STATIC_INDEPENDENT";
    }
    if (status === "NOT_VULNERABLE" && (!counterEvidence.length || !finding.coverage_conditions.length || !validation.coverage_complete)) {
      status = "INCONCLUSIVE";
      downgrades.push("NOT_VULNERABLE requires counter-evidence and complete explicit coverage");
    }
    if (["VULNERABLE", "NOT_VULNERABLE"].includes(status) && !staticEvidence.length && !dynamicEvidence.length) {
      status = "INCONCLUSIVE";
      downgrades.push("Conclusion has no validated evidence");
    }
    return {
      ...finding,
      finding_id: "",
      status,
      static_evidence: staticEvidence,
      dynamic_evidence: dynamicEvidence,
      counter_evidence: counterEvidence,
      limitations: [...finding.limitations, ...downgrades],
      attack_path: finding.attack_path || candidate.attack_path,
      finding_status: status,
      static_status: sslAssessment ? (sslAssessment.confirmed ? "CONFIRMED" : "INCONCLUSIVE") : (staticEvidence.length ? "OBSERVED" : "INCONCLUSIVE"),
      dynamic_status: dynamicStatusFor(related),
      probe_dynamic_status: probeDynamicStatuses(related),
      ...(sslAssessment ? { proceed_scope: sslAssessment.proceedScope } : {}),
      ...(confirmationBasis ? { confirmation_basis: confirmationBasis } : {}),
    };
  });
  for (const candidate of plan.candidates) {
    if (!findings.some((finding) => finding.finding_candidate_id === candidate.finding_candidate_id)) {
      findings.push(fallbackFinding(candidate, validation, "INCONCLUSIVE", ["Finding Analyzer omitted this candidate"]));
    }
  }
  return findings.map((finding, index) => ({ ...finding, finding_id: `finding_${String(index + 1).padStart(3, "0")}` }));
}

function fallbackFinding(candidate, validation, status, limitations) {
  const related = candidateProbeValidation(candidate.finding_candidate_id, validation);
  const dynamicIds = related.flatMap((probe) => probe.dynamic_evidence_ids || []);
  return {
    finding_id: "",
    finding_candidate_id: candidate.finding_candidate_id,
    vulnerability_type: candidate.vulnerability_type,
    title: `${candidate.vulnerability_type}: ${candidate.affected_component}`,
    severity: "INFO",
    confidence: "LOW",
    affected_component: candidate.affected_component,
    description: status === "BLOCKED" ? "Finding Analyzer 或执行环境受阻，不能形成漏洞结论。" : "证据或模型分析不足，不能形成确定漏洞结论。",
    attack_path: candidate.attack_path,
    status,
    static_evidence: candidate.static_evidence_refs.map((ref) => validation.evidence_catalog[`static_${ref}`]).filter(Boolean),
    dynamic_evidence: dynamicIds.map((id) => validation.evidence_catalog[id]).filter(Boolean),
    counter_evidence: [],
    coverage_conditions: [],
    verification_steps: ["查看候选攻击路径、Evidence Validator 和 missing_evidence"],
    limitations,
    missing_evidence: ["有效的 Finding Analyzer 结论及未覆盖条件"],
    finding_status: status,
    static_status: "INCONCLUSIVE",
    dynamic_status: dynamicStatusFor(related),
    probe_dynamic_status: probeDynamicStatuses(related),
  };
}

export function fallbackFindings(plan, validation, status, error) {
  return plan.candidates.map((candidate, index) => ({
    ...fallbackFinding(candidate, validation, status, [String(error)]),
    finding_id: `finding_${String(index + 1).padStart(3, "0")}`,
  }));
}

export async function analyzeFindingsWithModel({ ctx, store, signal, skill, plan, validation, round, allowSupplemental }) {
  const modelOutput = await requestModelJson({
    ctx, store, signal,
    purpose: allowSupplemental ? "finding_analysis_with_supplemental_planning" : "final_finding_analysis",
    systemPrompt: analysisPrompt(skill, allowSupplemental),
    input: {
      apk: validation.target_identity,
      candidates: plan.candidates,
      attack_surface: plan.attackSurface,
      probe_plan: plan.probes,
      evidence_validation: compactValidation(validation),
      uncovered_conditions: plan.uncovered_conditions,
    },
    artifactPath: `findings/model_analysis_round_${round}.json`,
  });
  const findings = sanitizeFindings(modelOutput, plan, validation);
  return {
    findings,
    supplementalProbes: allowSupplemental ? modelOutput.supplemental_probes : [],
    analysisLimitations: modelOutput.analysis_limitations,
  };
}
