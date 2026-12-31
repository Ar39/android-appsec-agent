import { requestModelJson } from "./model-client.js";
import { materializeProbePlan } from "./planning.js";
import { loadSchemaRegistry } from "./schema.js";

const schemas = loadSchemaRegistry();

function methodExcerpt(source, methodName, maxLength) {
  if (!source) return "";
  const index = source.indexOf(`${methodName}(`);
  if (index < 0) return source.slice(0, maxLength);
  const start = Math.max(0, source.lastIndexOf("\n", index));
  return source.slice(start, start + maxLength);
}

export function staticInputForModel(staticResult, manifest) {
  const excerpts = {};
  let budget = 12_000;
  const seen = new Set();
  for (const method of staticResult.methods) {
    const key = `${method.class_name}.${method.method_name}`;
    if (seen.has(key) || budget <= 0) continue;
    seen.add(key);
    const source = staticResult.sources[method.class_name];
    if (!source) continue;
    const excerpt = methodExcerpt(source, method.method_name, Math.min(5000, budget));
    excerpts[key] = excerpt;
    budget -= excerpt.length;
  }
  return {
    apk: {
      package: manifest.target.package,
      sha256: manifest.target.apk_sha256,
      device: manifest.device,
    },
    manifest: {
      package_name: staticResult.manifest.package_name,
      target_sdk: staticResult.manifest.target_sdk,
      components: staticResult.manifest.components,
      xml: (staticResult.manifest.xml || "").slice(0, 8_000),
    },
    asc_observations: staticResult.observations,
    method_references: staticResult.methods.map((method) => ({
      method_id: method.method_id,
      api: method.api,
      reference_key: method.reference_key,
      class_name: method.class_name,
      method_name: method.method_name,
      descriptor: method.descriptor,
      evidence: method.evidence,
      source_artifact: method.source_artifact,
      disassembly_artifact: method.disassembly_artifact,
      disassembly_excerpt: method.disassembly_excerpt,
      ssl_control_flow: method.ssl_control_flow,
      intent_redirections: method.intent_redirections,
    })),
    targeted_source_excerpts: excerpts,
    asc_limitations: staticResult.callGraphEntries.filter((entry) => entry.status === "UNAVAILABLE").map((entry) => entry.error),
    available_hook_templates: undefined,
  };
}

function plannerPrompt(skill) {
  return `${skill}\n\n你是 Pi Planner。阅读 ASC 真实证据，识别 Source、处理/安全约束、Sink、组件可达性、攻击前提和可能攻击路径。你不能仅凭 API 名称或字符串决定漏洞。候选可以包括风险线索，但必须说明还缺什么。你只能提出用于补证的 Probe，不执行命令，不生成 Frida 脚本。\n\n严格输出符合 planner-output.schema.json 的单个 JSON 对象，不要 Markdown。static_evidence_refs 只能使用输入 method_id。entry_component 是攻击入口 Activity/组件，affected_component 是 Sink 或漏洞类；external_attack_claimed 表示是否声称外部攻击者可达。Manifest 可达性由代码复核。\n\ntemplate_id 只能选择输入注册表中的 H01-H08；template_parameters.methods 只能选模板固定方法，static_method_refs 只能用于允许参数化的模板。没有明确目的不要 Probe，不要盲装所有 Hook。trigger 只能是 activity/deeplink/intent，必须符合 Manifest；type=activity 仅用于不带 action/data_uri/string_extras 的纯组件启动，带 action、data_uri 或 string_extras 时必须使用 type=intent；DeepLink 嵌套 Canary 使用 {{CANARY_URL_ENCODED}}，Intent url extra 使用 {{CANARY_URL}}。canary_profile 只能是 NONE、WEB、SSL_SELF_SIGNED。代码会生成唯一 Canary，不能由你编造。\n\n候选与 Probe 都必须写清 source、sink、attack_path、preconditions 和 coverage_limitations。需要确认外部 URL 数据流时，必须提供 source_observation(H04_URL_SOURCE)、真实 source static_evidence_refs 和 sink_static_evidence_refs；Source/Sink 必须能定位到真实代码调用关系，否则只能观测，不能确认。非导出 Activity 的 ADB 触发不能证明外部可达。SSL 候选必须检查 onReceivedSslError 方法内 proceed/cancel 控制流和注册关系。\n\n输出 Schema 由代码严格执行：attack_surface、candidates、probes、uncovered_conditions 为顶层必填字段。\n\n输出 Schema：${JSON.stringify(schemas["planner-output.schema.json"])}`;
}

export async function planWithModel({ ctx, store, signal, skill, templateDocument, staticResult, manifest, targetApk }) {
  const input = staticInputForModel(staticResult, manifest);
  input.available_hook_templates = templateDocument.templates.map((template) => ({
    id: template.id,
    category: template.category,
    methods: template.methods,
    implementation_status: template.implementation_status,
    device_verification: template.device_verification,
  }));
  const modelOutput = await requestModelJson({
    ctx, store, signal,
    purpose: "attack_surface_and_probe_planning",
    systemPrompt: plannerPrompt(skill),
    input,
    artifactPath: "plans/model_planner_round_0.json",
    maxTokens: 28000,
  });
  return materializeProbePlan(modelOutput, {
    runId: manifest.run_id,
    targetApk,
    packageName: manifest.target.package,
    staticResult,
  });
}

export function materializeSupplemental(plan, supplementalProbes, staticResult, targetApk, round) {
  const candidates = plan.candidates.map((candidate) => {
    const { finding_candidate_id, vulnerability_type, affected_component, entry_component, external_attack_claimed, source, sink, attack_path, preconditions, static_evidence_refs, manifest_reachability } = candidate;
    return { finding_candidate_id, vulnerability_type, affected_component, entry_component, external_attack_claimed, source, sink, attack_path, preconditions, static_evidence_refs, manifest_reachability };
  });
  return materializeProbePlan({
    attack_surface: plan.attackSurface,
    candidates,
    probes: supplementalProbes,
    uncovered_conditions: plan.uncovered_conditions,
  }, {
    runId: plan.run_id,
    targetApk,
    packageName: plan.package_name,
    staticResult,
    supplementalRound: round,
  });
}
