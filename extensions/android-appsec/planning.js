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

export function analyzeManifestReachability(manifest, className) {
  const component = componentFor(manifest, className);
  const result = {
    component: className,
    status: "UNKNOWN",
    externally_reachable: null,
    test_triggerable: null,
    triggered: null,
    reachability_evidence: [],
    trigger_evidence: [],
    limitations: [],
  };
  if (!component) {
    result.status = "NOT_COMPONENT";
    result.externally_reachable = false;
    result.test_triggerable = false;
    result.limitations.push("Component is not declared as an Activity in the target Manifest");
    return result;
  }
  if (component.kind !== "activity") {
    result.externally_reachable = false;
    result.limitations.push("V1 reachability analysis only supports Activity components");
    return result;
  }
  if (component.enabled === false || manifest.application_enabled === false) {
    result.status = "NOT_EXPORTED";
    result.externally_reachable = false;
    result.test_triggerable = false;
    result.reachability_evidence.push("Component or application is disabled");
    return result;
  }
  const permission = component.effective_permission || component.permission || manifest.application_permission;
  if (component.exported === false) {
    result.status = "NOT_EXPORTED";
    result.externally_reachable = false;
    result.reachability_evidence.push("android:exported=false; Intent filters do not override this");
    return result;
  }
  if (component.exported === true) {
    result.reachability_evidence.push("android:exported=true");
  } else {
    const targetSdk = Number.parseInt(manifest.target_sdk, 10);
    if (!Number.isFinite(targetSdk)) {
      result.limitations.push("targetSdkVersion is missing or invalid; exported default is UNKNOWN");
      return result;
    }
    if (!Array.isArray(component.intent_actions)) {
      result.limitations.push("Intent filter information is incomplete; exported default is UNKNOWN");
      return result;
    }
    if (targetSdk >= 31) {
      result.limitations.push("targetSdkVersion>=31 requires explicit android:exported; no reachability assumption is made");
      return result;
    }
    if (!component.intent_actions.length) {
      result.status = "NOT_EXPORTED";
      result.externally_reachable = false;
      result.reachability_evidence.push(`targetSdkVersion=${targetSdk} legacy default with no Intent filter`);
      return result;
    }
    result.reachability_evidence.push(`targetSdkVersion=${targetSdk} legacy exported default plus an Activity Intent filter`);
  }
  if (permission) {
    result.status = "PERMISSION_PROTECTED";
    result.externally_reachable = null;
    result.reachability_evidence.push(`External access requires permission ${permission}`);
    result.limitations.push("Only external principals holding the required permission can access the component");
  } else {
    result.status = "PUBLIC";
    result.externally_reachable = true;
    result.reachability_evidence.push("No component/application permission restriction was reported by ASC");
  }
  return result;
}

export function manifestReachability(manifest, className) {
  return analyzeManifestReachability(manifest, className).status;
}

function assessTestTriggerability(reachability) {
  return {
    test_triggerable: reachability.test_triggerable === false ? false : true,
    trigger_evidence: ["Static trigger plan has a declared component and a validated action/scheme"],
    limitations: ["Planned ADB trigger capability only; runtime permission, app state and device policy remain unverified"],
  };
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

function materializeTrigger(rawTrigger, canaryUrl, manifest, packageName, fallbackActivity) {
  const trigger = JSON.parse(JSON.stringify(rawTrigger));
  // An explicit-component intent carrying action/data/extras is an intent trigger.
  // Normalize planner output so the executor receives the supported trigger type.
  if (trigger.type === "activity" && (trigger.action || trigger.string_extras || trigger.data_uri)) {
    if (!trigger.action) {
      throw new Error("Activity trigger with data_uri/string_extras requires a declared action; use type intent");
    }
    trigger.type = "intent";
  }
  // The schema allows intent/deeplink triggers without an explicit activity;
  // resolve it from the candidate entry component or the unique declaring component.
  if (!trigger.activity && trigger.type !== "activity" && fallbackActivity) {
    trigger.activity = fallbackActivity;
  }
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
    let component = componentFor(manifest, trigger.activity);
    if (!component || !(component.intent_actions || []).includes(trigger.action)) {
      const declaring = (manifest.components || []).filter((entry) => entry.kind === "activity" && (entry.intent_actions || []).includes(trigger.action));
      if (declaring.length === 1) {
        component = declaring[0];
        trigger.activity = component.name;
      }
    }
    const declaredActions = component?.intent_actions || [];
    if (!declaredActions.includes(trigger.action)) throw new Error(`Intent action is not declared by ${trigger.activity || "any target activity"}`);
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
  const parameters = JSON.parse(JSON.stringify(probe.template_parameters || {}));
  // Template placeholders such as {{static_class}}.{{static_method}} are
  // represented by static_method_refs; strip them before validating limits.
  if (Array.isArray(parameters.methods)) {
    parameters.methods = [...new Set(parameters.methods.filter((method) => !String(method).includes("{{")))];
  }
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
      event_role: "sink",
      static_evidence_ref: ref,
    });
  }
  return hooks;
}

const SOURCE_REFERENCE_KEYS = new Set(["intentGetData", "intentGetDataString", "intentGetStringExtra", "bundleGetString", "uriGetQueryParameter"]);
const SINK_REFERENCE_KEYS = new Set(["loadUrl", "postUrl", "loadDataWithBaseURL"]);

function materializeSourceObservation(probe, staticMethods) {
  if (!probe.source_observation) return { hooks: [], observation: null };
  if (probe.template_id !== "H03_URL_LOAD") {
    throw new Error("source_observation currently requires H03_URL_LOAD");
  }
  const source = probe.source_observation;
  const template = getHookTemplate(source.template_id);
  validateTemplateParameters(template, source.template_parameters || {});
  const selected = source.template_parameters.methods || [];
  const allowed = fixedTemplateMethods(template);
  if (!selected.length || selected.some((method) => !allowed.includes(method))) throw new Error("Invalid H04_URL_SOURCE methods");
  const sourceRefs = source.static_evidence_refs.map((ref) => staticMethods.get(ref));
  if (sourceRefs.some((method) => !method || !SOURCE_REFERENCE_KEYS.has(method.reference_key))) throw new Error("Source refs must identify actual Intent/Uri source call sites");
  const sinkRefIds = probe.sink_static_evidence_refs || probe.static_evidence_refs;
  const sinkRefs = sinkRefIds.map((ref) => staticMethods.get(ref));
  if (sinkRefs.some((method) => !method || !SINK_REFERENCE_KEYS.has(method.reference_key))) throw new Error("Sink refs must identify actual URL loading call sites");
  const businessLocation = (method) => `${method.class_name}.${method.method_name}${method.descriptor}`;
  const sourceLocations = sourceRefs.map(businessLocation);
  const sinkLocations = sinkRefs.map(businessLocation);
  const shared = sourceLocations.filter((location) => sinkLocations.includes(location));
  const observation = {
    ...source,
    static_call_chain_verified: shared.length > 0,
    source_method_locations: sourceLocations,
    sink_method_locations: sinkLocations,
    shared_business_methods: shared,
    limitations: shared.length ? [] : ["ASC source and sink are not in the same method; no reliable call-chain relation was supplied"],
  };
  const hooks = selected.map((method, index) => ({
    template_id: source.template_id,
    method,
    required: index === 0,
    capture: template.capture,
    evidence_role: "untrusted_url_source",
    event_role: "source",
  }));
  return { hooks, observation };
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
    const reachability = analyzeManifestReachability(staticResult.manifest, candidate.entry_component);
    const actual = reachability.status;
    if (candidate.manifest_reachability !== actual) {
      warnings.push(`${candidate.finding_candidate_id}: model reachability ${candidate.manifest_reachability} replaced by Manifest fact ${actual}`);
    }
    return { ...candidate, model_manifest_reachability: candidate.manifest_reachability, manifest_reachability: actual, reachability };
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
    const trigger = materializeTrigger(probe.trigger, canary.canary_url, staticResult.manifest, packageName, candidate.entry_component);
    let sourceObservation;
    if (probe.template_id === "H03_URL_LOAD") {
      sourceObservation = materializeSourceObservation(probe, staticMethods);
    } else {
      if (probe.source_observation) warnings.push(`${probeId}: source_observation is only supported for H03_URL_LOAD and was ignored`);
      sourceObservation = { hooks: [], observation: null };
    }
    const targetClass = trigger.activity || candidate.entry_component;
    const reachability = analyzeManifestReachability(staticResult.manifest, targetClass);
    const triggerability = reachability.test_triggerable === false ? { test_triggerable: false, trigger_evidence: [], limitations: reachability.limitations } : assessTestTriggerability(reachability);
    return {
      ...probe,
      probe_id: probeId,
      run_id: runId,
      target_apk: targetApk,
      vulnerability_type: candidate.vulnerability_type,
      target_class: targetClass,
      target_method: probe.sink,
      manifest_reachability: reachability.status,
      externally_reachable: reachability.externally_reachable,
      reachability,
      test_triggerable: triggerability.test_triggerable,
      trigger_evidence: triggerability.trigger_evidence,
      trigger_limitations: triggerability.limitations,
      triggered: null,
      trigger,
      ...canary,
      canary_required: probe.canary_profile !== "NONE" && ["H03_URL_LOAD", "H04_URL_SOURCE", "H07_FILE_ACCESS", "H08_JAVASCRIPT_EXECUTION"].includes(probe.template_id),
      hook_targets: [...materializeHooks(probe, staticMethods), ...sourceObservation.hooks],
      source_observation: sourceObservation.observation,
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
