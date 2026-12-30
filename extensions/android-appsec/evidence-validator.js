import { createHash } from "node:crypto";
function stringsIn(value, output = []) {
  if (typeof value === "string") output.push(value);
  else if (Array.isArray(value)) value.forEach((item) => stringsIn(item, output));
  else if (value && typeof value === "object") Object.values(value).forEach((item) => stringsIn(item, output));
  return output;
}

function hitIndex(result, hit) {
  return result.hook_hits.findIndex((candidate) => candidate === hit || (candidate.script_id === hit.script_id && candidate.index === hit.index && candidate.timestamp === hit.timestamp));
}

export function strictCanaryValidation(probe, result) {
  if (!probe.canary_required) return { status: "NOT_REQUIRED", matched_hit_ids: [], observed: [] };
  if (!probe.canary_url || !probe.canary_nonce) return { status: "MISSING_CANARY", matched_hit_ids: [], observed: [] };
  const observed = [];
  const matched = [];
  let mismatched = false;
  const sinkMethods = new Set((probe.hook_targets || []).filter((hook) => (hook.event_role || "sink") === "sink").map((hook) => hook.method));
  for (const [index, hit] of (result?.hook_hits || []).entries()) {
    if (hit?.type !== "hook_invocation" || !sinkMethods.has(hit.payload?.method)) continue;
    const values = stringsIn({ args: hit.payload?.args, retval: hit.payload?.retval, return_value: hit.payload?.return_value, returnValue: hit.payload?.returnValue });
    observed.push(...values.filter((value) => value.includes("android-appsec-canary")));
    if (values.includes(probe.canary_url)) matched.push(`dynamic_${probe.probe_id}_${index}`);
    else if (values.some((value) => value.includes(probe.canary_nonce) || value.includes("android-appsec-canary"))) mismatched = true;
  }
  return {
    status: matched.length ? "MATCHED" : (mismatched || observed.length ? "MISMATCHED" : "NOT_OBSERVED"),
    expected: probe.canary_url,
    nonce: probe.canary_nonce,
    matched_hit_ids: matched,
    observed: [...new Set(observed)],
  };
}

function invocationValues(hit) {
  return stringsIn({ args: hit.payload?.args, retval: hit.payload?.retval, return_value: hit.payload?.return_value, returnValue: hit.payload?.returnValue });
}

function runtimeInvocationContext(hit) {
  const context = hit.payload?.invocation_context;
  if (!context) return null;
  const rootInvocationId = context.root_invocation_id;
  const rootMethodSignature = context.root_method_signature;
  if (!rootInvocationId || !rootMethodSignature) return null;
  return {
    root_invocation_id: rootInvocationId,
    root_method_signature: rootMethodSignature,
    method_signature: context.method_signature || null,
    local_invocation_id: context.invocation_id || null,
    parent_invocation_id: context.parent_invocation_id || null,
    depth: context.depth ?? null,
  };
}

function businessFrame(hit, businessMethod) {
  return (hit.payload?.backtrace || []).find((frame) => typeof frame === "string" && frame.includes(businessMethod));
}

export function validateSourceSinkCorrelation({ candidate, probe, result, validHits, manifest, processMatch }) {
  const observation = probe.source_observation;
  const fail = (status, evaluation = {}) => ({
    status,
    confirmed: false,
    limitations: evaluation.limitations || [`Source/Sink correlation rejected: ${status}`],
    source_event_id: evaluation.sourceEventId || evaluation.source_event_id || null,
    sink_event_id: evaluation.sinkEventId || evaluation.sink_event_id || null,
    source_value: evaluation.sourceValue ?? null,
    sink_value: evaluation.sinkValue ?? null,
    association_reason: evaluation.associationReason || `Best available Source/Sink candidate failed validation: ${status}`,
    validation_failure_reason: status,
    evidence_levels: evaluation.evidence_levels || {
      exact_value_match: false,
      context_association: false,
      static_dataflow_support: false,
      invocation_association: false,
    },
  });
  if (!observation) return fail("SOURCE_OBSERVATION_MISSING");
  if (!observation.static_call_chain_verified || !observation.shared_business_methods?.length) {
    return fail("STATIC_CALL_CHAIN_UNVERIFIED");
  }
  const sourceHits = validHits.filter((item) => item.role === "source");
  const sinkHits = validHits.filter((item) => item.role === "sink");
  if (!sourceHits.length || !sinkHits.length) return fail("SOURCE_OR_SINK_NOT_OBSERVED");
  const businessMethod = observation.shared_business_methods[0].split("(", 1)[0];
  const evaluations = [];
  for (const source of sourceHits) {
    for (const sink of sinkHits) {
      const runMatch = result.run_id === probe.run_id && result.device_id === manifest.device.serial &&
        (!source.hit.run_id || source.hit.run_id === probe.run_id) && (!sink.hit.run_id || sink.hit.run_id === probe.run_id) &&
        (!source.hit.device_id || source.hit.device_id === manifest.device.serial) && (!sink.hit.device_id || sink.hit.device_id === manifest.device.serial);
      const processAssociation = processMatch && source.hit.payload?.threadId !== undefined && sink.hit.payload?.threadId !== undefined && source.hit.payload.threadId === sink.hit.payload.threadId;
      const orderMatch = Number(source.hit.timestamp) <= Number(sink.hit.timestamp);
      const exactValueMatch = invocationValues(source.hit).includes(probe.canary_url) && invocationValues(sink.hit).includes(probe.canary_url);
      const sourceContext = runtimeInvocationContext(source.hit);
      const sinkContext = runtimeInvocationContext(sink.hit);
      const contextAvailable = Boolean(sourceContext && sinkContext);
      const invocationMatch = contextAvailable && sourceContext.root_invocation_id === sinkContext.root_invocation_id && sourceContext.root_method_signature === businessMethod && sinkContext.root_method_signature === businessMethod;
      const sourceFrame = businessFrame(source.hit, businessMethod);
      const sinkFrame = businessFrame(sink.hit, businessMethod);
      const frameMatch = Boolean(sourceFrame && sinkFrame);
      const sourceEventId = `dynamic_${probe.probe_id}_${source.index}`;
      const sinkEventId = `dynamic_${probe.probe_id}_${sink.index}`;
      const sourceValue = invocationValues(source.hit).find((value) => value.includes("android-appsec-canary")) || invocationValues(source.hit)[0] || null;
      const sinkValue = invocationValues(sink.hit).find((value) => value.includes("android-appsec-canary")) || invocationValues(sink.hit)[0] || null;
      const evidenceLevels = {
        exact_value_match: exactValueMatch,
        context_association: runMatch && processAssociation && orderMatch && frameMatch,
        static_dataflow_support: observation.static_call_chain_verified,
        invocation_association: invocationMatch,
      };
      evaluations.push({
        source, sink, runMatch, processAssociation, orderMatch, exactValueMatch,
        sourceContext, sinkContext, contextAvailable, invocationMatch,
        sourceFrame, sinkFrame, frameMatch, sourceEventId, sinkEventId,
        sourceValue, sinkValue,
        associationReason: `Candidate ${sourceEventId} -> ${sinkEventId}: exact=${exactValueMatch}, context=${runMatch && processAssociation && orderMatch && frameMatch}, static=${observation.static_call_chain_verified}, invocation=${invocationMatch}`,
        evidence_levels: evidenceLevels,
        score: (exactValueMatch ? 100 : 0) + (runMatch ? 10 : 0) + (processAssociation ? 10 : 0) + (orderMatch ? 5 : 0) + (frameMatch ? 5 : 0) + (invocationMatch ? 5 : 0),
      });
    }
  }
  evaluations.sort((left, right) => right.score - left.score);
  for (const evaluation of evaluations) {
    if (evaluation.runMatch && evaluation.processAssociation && evaluation.orderMatch && evaluation.exactValueMatch && evaluation.invocationMatch && evaluation.frameMatch) {
      const identity = [...(result.pid_before || []), ...(result.pid_after || [])].find((item) => item.pid === result.frida_pid && item.cmdline === manifest.target.package);
      const digest = createHash("sha256").update(probe.canary_url).digest("hex");
      return {
        status: "CONFIRMED",
        confirmed: true,
        run_id: result.run_id,
        device_id: result.device_id,
        target_process: identity || { pid: result.frida_pid, cmdline: manifest.target.package },
        invocation_id: evaluation.sinkContext.root_invocation_id,
        source_event_id: evaluation.sourceEventId,
        sink_event_id: evaluation.sinkEventId,
        canary_id: probe.canary_nonce,
        argument_sha256: digest,
        source_value_sha256: digest,
        sink_value_sha256: digest,
        source_value: evaluation.sourceValue,
        sink_value: evaluation.sinkValue,
        association_reason: "Exact Canary, run/device/process/thread/time/static business frame and real root invocation all match",
        validation_failure_reason: null,
        source_invocation_context: evaluation.sourceContext,
        sink_invocation_context: evaluation.sinkContext,
        call_chain: { business_method: businessMethod, source_frame: evaluation.sourceFrame, sink_frame: evaluation.sinkFrame, thread_id: evaluation.source.hit.payload.threadId, root_invocation_id: evaluation.sinkContext.root_invocation_id },
        evidence_levels: evaluation.evidence_levels,
        limitations: [],
      };
    }
  }
  const best = evaluations[0];
  if (!best.runMatch) return fail("RUN_OR_DEVICE_MISMATCH", best);
  if (!best.processAssociation) return fail("PROCESS_MISMATCH", best);
  if (!best.orderMatch) return fail("INVOCATION_ORDER_MISMATCH", best);
  if (!best.exactValueMatch) return fail("CANARY_MISMATCH", best);
  if (!best.frameMatch) return fail("INVOCATION_MISMATCH", best);
  if (!best.contextAvailable) return fail("INVOCATION_CONTEXT_UNAVAILABLE", best);
  return fail("INVOCATION_MISMATCH", best);
}

export function urlEvidenceStates(candidate, probe, facts, canary, correlation) {
  const states = [];
  if ((facts.sink_invocation_count ?? facts.valid_invocation_count) > 0) states.push("URL_LOAD_OBSERVED");
  const source = (candidate?.source || "").trim().toLowerCase();
  const sourceUnknown = !source || ["unknown", "unclear", "n/a", "unknown source", "无法确定", "未知"].includes(source);
  const sourceIdentified = !sourceUnknown && candidate?.external_attack_claimed === true && probe.source_observation?.static_call_chain_verified === true && (probe.source_observation.static_evidence_refs || []).length > 0;
  if (sourceIdentified) states.push("UNTRUSTED_URL_SOURCE_IDENTIFIED");
  if (canary.status === "MATCHED") states.push("CANARY_MATCHED");
  const sourceToLoad = sourceIdentified && canary.status === "MATCHED" && correlation?.status === "CONFIRMED" && facts.run_match && facts.target_process_match;
  if (sourceToLoad) states.push("URL_SOURCE_TO_LOAD_CONFIRMED");
  else states.push("ATTACK_PATH_UNCONFIRMED");
  return states;
}

function staticEvidenceCatalog(staticResult) {
  const catalog = {};
  for (const method of staticResult.methods) {
    const id = `static_${method.method_id}`;
    const methodLevelProceed = method.reference_key === "sslProceed" &&
      method.method_name === "onReceivedSslError" &&
      method.descriptor === "(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V" &&
      (method.evidence || []).some((item) => item.target_name === "proceed");
    catalog[id] = {
      evidence_id: id,
      kind: "static",
      class_name: method.class_name,
      method_name: method.method_name,
      descriptor: method.descriptor,
      reference_key: method.reference_key,
      summary: `${method.class_name}.${method.method_name}${method.descriptor} references ${method.api}`,
      artifact_path: typeof method.source_artifact === "string" ? method.source_artifact : method.artifact_path,
      pointer: `${method.class_name}.${method.method_name}${method.descriptor}`,
      method_level_proceed_verified: methodLevelProceed,
      ssl_control_flow: method.ssl_control_flow || { state: "CONTROL_FLOW_UNKNOWN", limitations: ["No method-level SSL control-flow analysis"] },
      client_registrations: method.client_registrations || [],
      intent_redirections: method.intent_redirections || [],
      disassembly_artifact: method.disassembly_artifact,
      validated: Boolean(method.artifact_path),
    };
  }
  return catalog;
}

export function validateEvidence({ manifest, staticResult, plan, probeResults, packageName }) {
  const catalog = staticEvidenceCatalog(staticResult);
  const targetIdentity = {
    run_id: manifest.run_id,
    package: manifest.target.package,
    apk_sha256: manifest.target.apk_sha256,
    asc_package: staticResult.apk_summary?.package_name,
    asc_sha256: staticResult.apk_summary?.sha256,
    verified: Boolean(staticResult.apk_summary) && staticResult.apk_summary.package_name === manifest.target.package && staticResult.apk_summary.sha256 === manifest.target.apk_sha256,
  };
  const probes = [];
  const conflicts = [];
  for (const probe of plan.probes) {
    const result = probeResults.find((candidate) => candidate.probe_id === probe.probe_id);
    const executionId = `execution_${probe.probe_id}`;
    const probeConflicts = [];
    if (!result) {
      probes.push({ probe_id: probe.probe_id, execution_evidence_id: executionId, error: "Missing probe result", facts: { target_path_reached: false } });
      conflicts.push(`${probe.probe_id}: missing result`);
      continue;
    }
    const installations = result.hook_installations || [];
    const scriptMethods = new Map();
    for (const installation of installations) {
      if (installation.script_id) scriptMethods.set(installation.script_id, installation.method);
    }
    const expectedMethods = new Map(probe.hook_targets.map((hook) => [hook.method, hook]));
    const validHits = [];
    for (const [index, hit] of (result.hook_hits || []).entries()) {
      if (hit?.type !== "hook_invocation") continue;
      const method = hit.payload?.method;
      const methodMatch = expectedMethods.has(method) || [...expectedMethods.keys()].some((expected) => !expected.includes("(") && expected === method);
      const scriptMatch = !hit.script_id || scriptMethods.get(hit.script_id) === method;
      const timestamp = Number(hit.timestamp);
      const started = Date.parse(result.started_at);
      const finished = Date.parse(result.finished_at);
      const timeMatch = Number.isFinite(timestamp) && timestamp >= started && timestamp <= finished;
      if (!methodMatch) probeConflicts.push(`hook_hits[${index}] method ${method} is outside the plan`);
      if (!scriptMatch) probeConflicts.push(`hook_hits[${index}] script_id does not match this probe installation`);
      if (!timeMatch) probeConflicts.push(`hook_hits[${index}] timestamp is outside probe execution`);
      if (methodMatch && scriptMatch && timeMatch) validHits.push({ hit, index, role: expectedMethods.get(method)?.event_role || "sink" });
    }
    const identities = [...(result.pid_before || []), ...(result.pid_after || [])];
    const processMatch = identities.some((identity) => identity.pid === result.frida_pid && identity.cmdline === packageName);
    if (!processMatch) probeConflicts.push("Frida PID is not backed by a target package process identity snapshot");
    if (result.process_changed) probeConflicts.push("Process identity changed during this probe; invocation-to-lifetime association requires review");
    if (result.run_id !== plan.run_id) probeConflicts.push("Probe run_id mismatch");
    const canary = strictCanaryValidation(probe, result);
    const correlation = validateSourceSinkCorrelation({ candidate: plan.candidates.find((candidate) => candidate.finding_candidate_id === probe.finding_candidate_id), probe, result, validHits, manifest, processMatch });
    const dynamicIds = [];
    for (const { hit, index } of validHits) {
      const id = `dynamic_${probe.probe_id}_${index}`;
      dynamicIds.push(id);
      catalog[id] = {
        evidence_id: id,
        kind: "dynamic",
        summary: `${hit.payload.method} args=${JSON.stringify(hit.payload.args || [])}`,
        artifact_path: result.artifact_path,
        pointer: `hook_hits[${index}]`,
        probe_id: probe.probe_id,
        event_role: expectedMethods.get(hit.payload.method)?.event_role || "sink",
        script_id: hit.script_id,
        timestamp: hit.timestamp,
        registered_client_class: /setWebViewClient/i.test(hit.payload.method) && typeof hit.payload.args?.[0] === "string" && hit.payload.args[0].split("@", 1)[0].endsWith("WebViewClient") ? hit.payload.args[0].split("@", 1)[0] : null,
        validated: processMatch && result.run_id === plan.run_id,
      };
    }
    catalog[executionId] = {
      evidence_id: executionId,
      kind: "execution",
      summary: `trigger=${result.trigger_status}; hooks=${result.hook_status}; manifest_reachability=${probe.manifest_reachability}; process_match=${processMatch}`,
      artifact_path: result.artifact_path,
      pointer: "trigger_status/hook_installations/pid_before/pid_after",
      probe_id: probe.probe_id,
      validated: true,
    };
    if (probe.canary_required && canary.status === "MISMATCHED") {
      const id = `counter_${probe.probe_id}_canary_mismatch`;
      catalog[id] = {
        evidence_id: id, kind: "counter",
        summary: `Observed Canary-like values do not exactly equal the unique expected Canary: ${canary.observed.join(", ")}`,
        artifact_path: result.artifact_path, pointer: "hook_hits", probe_id: probe.probe_id, validated: true,
      };
      canary.counter_evidence_id = id;
    }
    const sourceReached = validHits.some((item) => item.role === "source");
    const sinkReached = validHits.some((item) => item.role === "sink");
    let fullPathReached;
    if (probe.source_observation) {
      fullPathReached = correlation.status === "CONFIRMED";
    } else {
      const requiredMethods = probe.hook_targets.filter((hook) => hook.required).map((hook) => hook.method);
      fullPathReached = requiredMethods.length
        ? requiredMethods.every((method) => validHits.some((item) => item.hit.payload?.method === method))
        : sinkReached;
    }
    const facts = {
      run_match: result.run_id === plan.run_id,
      trigger_success: result.trigger_status === "success",
      required_hooks_installed: installations.some((item) => item.required) && installations.filter((item) => item.required).every((item) => item.status === "installed"),
      target_process_match: processMatch,
      source_reached: sourceReached,
      sink_reached: sinkReached,
      full_path_reached: fullPathReached,
      target_path_reached: fullPathReached,
      valid_invocation_count: validHits.length,
      sink_invocation_count: validHits.filter((item) => item.role === "sink").length,
      source_invocation_count: validHits.filter((item) => item.role === "source").length,
      source_sink_confirmed: correlation.status === "CONFIRMED",
      manifest_reachability: probe.manifest_reachability,
      externally_reachable: probe.externally_reachable,
      test_triggerable: probe.test_triggerable,
      triggered: result.trigger_status === "success",
      reachability_evidence: probe.reachability?.reachability_evidence || [],
      trigger_evidence: [{ artifact_path: result.artifact_path, pointer: "trigger_status", planned: probe.test_triggerable }],
      adb_trigger_is_not_external_reachability: true,
      canary_status: canary.status,
      execution_blocked: result.status === "BLOCKED" || result.trigger_status === "blocked",
      coverage_complete: false,
    };
    facts.url_evidence_states = urlEvidenceStates(plan.candidates.find((candidate) => candidate.finding_candidate_id === probe.finding_candidate_id), probe, facts, canary, correlation);
    result.coverage = { source_reached: sourceReached, sink_reached: sinkReached, full_path_reached: fullPathReached };
    probes.push({
      probe_id: probe.probe_id,
      finding_candidate_id: probe.finding_candidate_id,
      execution_evidence_id: executionId,
      dynamic_evidence_ids: dynamicIds,
      facts,
      canary,
      source_sink_correlation: correlation,
      process: { frida_pid: result.frida_pid, before: result.pid_before, after: result.pid_after, changed: result.process_changed },
      limitations: result.limitations,
      conflicts: probeConflicts,
    });
    conflicts.push(...probeConflicts.map((conflict) => `${probe.probe_id}: ${conflict}`));
  }
  return {
    run_id: plan.run_id,
    target_identity: targetIdentity,
    probes,
    evidence_catalog: catalog,
    conflicts,
    coverage_complete: false,
    note: "Objective evidence only. This validator never decides whether a vulnerability exists.",
  };
}
