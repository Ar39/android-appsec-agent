import { randomBytes } from "node:crypto";
import { assertSchema, loadSchemaRegistry } from "./schema.js";
import { fixedTemplateMethods, getHookTemplate, validateTemplateParameters } from "./template-registry.js";

const schemas = loadSchemaRegistry();

export function activityXml(manifest, className) {
  const xml = manifest.xml || "";
  const escaped = className.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = xml.match(new RegExp(`<activity\\b[^>]*android:name="${escaped}"[^>]*>([\\s\\S]*?)</activity>`));
  return match?.[0] || "";
}

export function componentFor(manifest, className) {
  return (manifest.components || []).find((component) => component.kind === "activity" && component.name === className);
}

export function manifestReachability(manifest, className) {
  const component = componentFor(manifest, className);
  if (!component) return "NOT_COMPONENT";
  if (component.exported === false) return "NOT_EXPORTED";
  const targetSdk = Number.parseInt(manifest.target_sdk || "31", 10);
  const exported = component.exported === true || ((component.intent_actions || []).length > 0 && targetSdk <= 30);
  if (!exported) return "NOT_EXPORTED";
  return component.effective_permission || component.permission ? "PERMISSION_PROTECTED" : "PUBLIC";
}

function newCanary(runId, probeId, profile) {
  if (profile === "NONE") return { canary_url: null, canary_nonce: null };
  const nonce = randomBytes(12).toString("hex");
  const host = profile === "SSL_SELF_SIGNED" ? "self-signed.badssl.com" : "example.com";
  const value = `https://${host}/android-appsec-canary/${nonce}?run_id=${encodeURIComponent(runId)}&probe_id=${probeId}&nonce=${nonce}`;
  return { canary_url: value, canary_nonce: nonce };
}

function expandCanary(value, canaryUrl) {
  if (typeof value !== "string") return value;
  return value.replaceAll("{{CANARY_URL_ENCODED}}", encodeURIComponent(canaryUrl || ""))
    .replaceAll("{{CANARY_URL}}", canaryUrl || "");
}

function materializeTrigger(rawTrigger, canaryUrl, manifest, packageName) {
  const trigger = JSON.parse(JSON.stringify(rawTrigger));
  if (trigger.activity && !(trigger.activity === packageName || trigger.activity.startsWith(packageName + "."))) {
    throw new Error(`Trigger activity is outside target package: ${trigger.activity}`);
  }
  if (trigger.type === "deeplink") {
    const component = componentFor(manifest, trigger.activity);
    const xml = activityXml(manifest, trigger.activity);
    const schemes = [...xml.matchAll(/android:scheme="([^"]+)"/g)].map((match) => match[1]);
    if (!component || !schemes.length) throw new Error(`DeepLink scheme is not declared by ${trigger.activity}`);
    trigger.value = expandCanary(trigger.value, canaryUrl);
    const actualScheme = trigger.value.split(":", 1)[0];
    if (!schemes.includes(actualScheme)) throw new Error(`DeepLink scheme ${actualScheme} is not in Manifest`);
    trigger.allowed_schemes = schemes;
  } else {
    if (trigger.value) throw new Error("Only deeplink triggers may contain value");
    if (trigger.data_uri) trigger.data_uri = expandCanary(trigger.data_uri, canaryUrl);
  }
  if (trigger.type === "intent") {
    const component = componentFor(manifest, trigger.activity);
    const declaredActions = component?.intent_actions || [];
    if (!declaredActions.includes(trigger.action)) throw new Error(`Intent action is not declared by ${trigger.activity}`);
    trigger.allowed_actions = [trigger.action];
    const extras = trigger.string_extras || {};
    if (Object.keys(extras).some((key) => key !== "url")) throw new Error("V1 only permits the url string extra");
    if (extras.url) trigger.string_extras = { url: expandCanary(extras.url, canaryUrl) };
  }
  if (trigger.type === "activity" && (trigger.action || trigger.string_extras || trigger.data_uri)) {
    throw new Error("Plain activity trigger cannot carry intent extras");
  }
  if (/\{\{CANARY_URL/.test(JSON.stringify(trigger))) throw new Error("Unknown Canary placeholder");
  return trigger;
}

function materializeHooks(probe, staticMethods) {
  const template = getHookTemplate(probe.template_id);
  const parameters = probe.template_parameters || {};
  validateTemplateParameters(template, parameters);
  const selected = parameters.methods || [];
  const allowed = fixedTemplateMethods(template);
  for (const method of selected) {
    if (!allowed.includes(method)) throw new Error(`${probe.template_id} does not allow method ${method}`);
  }
  const staticRefs = parameters.static_method_refs || [];
  const allowsStatic = template.methods.some((method) => method.allow_static_method_refs);
  if (staticRefs.length && !allowsStatic) throw new Error(`${probe.template_id} does not allow static_method_refs`);
  if (!selected.length && !staticRefs.length) throw new Error(`${probe.template_id} requires at least one observation method`);
  const hooks = selected.map((method, index) => ({
    template_id: probe.template_id,
    method,
    required: index === 0,
    capture: template.capture,
    evidence_role: template.methods.find((entry) => entry.method === method)?.evidence_role,
  }));
  for (const ref of staticRefs) {
    const method = staticMethods.get(ref);
    if (!method) throw new Error(`Unknown static_method_ref ${ref}`);
    hooks.push({
      template_id: probe.template_id,
      method: `${method.class_name}.${method.method_name}`,
      required: false,
      capture: template.capture,
      evidence_role: "static_method_observation",
      static_evidence_ref: ref,
    });
  }
  return hooks;
}

export function materializeProbePlan(modelOutput, context) {
  assertSchema(modelOutput, "planner-output.schema.json", schemas, "Planner output");
  const { runId, targetApk, packageName, staticResult, supplementalRound = 0 } = context;
  const staticMethods = new Map(staticResult.methods.map((method) => [method.method_id, method]));
  const candidateIds = new Set();
  const warnings = [];
  const candidates = modelOutput.candidates.map((candidate) => {
    if (candidateIds.has(candidate.finding_candidate_id)) throw new Error(`Duplicate ${candidate.finding_candidate_id}`);
    candidateIds.add(candidate.finding_candidate_id);
    for (const ref of candidate.static_evidence_refs) {
      if (!staticMethods.has(ref)) throw new Error(`Unknown static evidence ref ${ref}`);
    }
    const actual = manifestReachability(staticResult.manifest, candidate.entry_component);
    if (candidate.manifest_reachability !== actual) {
      warnings.push(`${candidate.finding_candidate_id}: model reachability ${candidate.manifest_reachability} replaced by Manifest fact ${actual}`);
    }
    return { ...candidate, model_manifest_reachability: candidate.manifest_reachability, manifest_reachability: actual };
  });
  const candidateMap = new Map(candidates.map((candidate) => [candidate.finding_candidate_id, candidate]));
  const probes = modelOutput.probes.map((probe, index) => {
    const candidate = candidateMap.get(probe.finding_candidate_id);
    if (!candidate) throw new Error(`Probe references unknown ${probe.finding_candidate_id}`);
    for (const ref of probe.static_evidence_refs) {
      if (!staticMethods.has(ref)) throw new Error(`Unknown probe static evidence ref ${ref}`);
    }
    if (supplementalRound > 0 && !(probe.purpose && probe.missing_evidence && probe.success_meaning && probe.failure_meaning)) {
      throw new Error("Supplemental probe must explain purpose, missing evidence, success meaning and failure meaning");
    }
    const probeId = supplementalRound ? `probe_s${supplementalRound}_${String(index + 1).padStart(3, "0")}` : `probe_${String(index + 1).padStart(3, "0")}`;
    const canary = newCanary(runId, probeId, probe.canary_profile);
    const trigger = materializeTrigger(probe.trigger, canary.canary_url, staticResult.manifest, packageName);
    const targetClass = trigger.activity || candidate.entry_component;
    return {
      ...probe,
      probe_id: probeId,
      run_id: runId,
      target_apk: targetApk,
      vulnerability_type: candidate.vulnerability_type,
      target_class: targetClass,
      target_method: probe.sink,
      manifest_reachability: manifestReachability(staticResult.manifest, targetClass),
      trigger,
      ...canary,
      canary_required: probe.canary_profile !== "NONE" && ["H03_URL_LOAD", "H04_URL_SOURCE", "H07_FILE_ACCESS", "H08_JAVASCRIPT_EXECUTION"].includes(probe.template_id),
      hook_targets: materializeHooks(probe, staticMethods),
      supplemental_round: supplementalRound,
    };
  });
  return {
    run_id: runId,
    target_apk: targetApk,
    package_name: packageName,
    attackSurface: modelOutput.attack_surface,
    candidates,
    probes,
    uncovered_conditions: modelOutput.uncovered_conditions,
    planning_warnings: warnings,
    supplemental_round: supplementalRound,
  };
}
