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
  for (const [index, hit] of (result?.hook_hits || []).entries()) {
    if (hit?.type !== "hook_invocation") continue;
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

export function urlEvidenceStates(candidate, probe, facts, canary) {
  const states = [];
  if (facts.valid_invocation_count > 0) states.push("URL_LOAD_OBSERVED");
  const source = (candidate?.source || "").trim().toLowerCase();
  const sourceUnknown = !source || ["unknown", "unclear", "n/a", "unknown source", "无法确定", "未知"].includes(source);
  const sourceIdentified = !sourceUnknown && candidate?.external_attack_claimed === true && (candidate.static_evidence_refs || []).length > 0;
  if (sourceIdentified) states.push("UNTRUSTED_URL_SOURCE_IDENTIFIED");
  if (canary.status === "MATCHED") states.push("CANARY_MATCHED");
  const sourceToLoad = sourceIdentified && canary.status === "MATCHED" && facts.valid_invocation_count > 0 && facts.run_match && facts.target_process_match;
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
      summary: `${method.class_name}.${method.method_name}${method.descriptor} references ${method.api}`,
      artifact_path: typeof method.source_artifact === "string" ? method.source_artifact : method.artifact_path,
      pointer: `${method.class_name}.${method.method_name}${method.descriptor}`,
      method_level_proceed_verified: methodLevelProceed,
      ssl_control_flow: method.ssl_control_flow || { state: "CONTROL_FLOW_UNKNOWN", limitations: ["No method-level SSL control-flow analysis"] },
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
      if (methodMatch && scriptMatch && timeMatch) validHits.push({ hit, index });
    }
    const identities = [...(result.pid_before || []), ...(result.pid_after || [])];
    const processMatch = identities.some((identity) => identity.pid === result.frida_pid && identity.cmdline === packageName);
    if (!processMatch) probeConflicts.push("Frida PID is not backed by a target package process identity snapshot");
    if (result.process_changed) probeConflicts.push("Process identity changed during this probe; invocation-to-lifetime association requires review");
    if (result.run_id !== plan.run_id) probeConflicts.push("Probe run_id mismatch");
    const canary = strictCanaryValidation(probe, result);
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
        script_id: hit.script_id,
        timestamp: hit.timestamp,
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
    const facts = {
      run_match: result.run_id === plan.run_id,
      trigger_success: result.trigger_status === "success",
      required_hooks_installed: installations.some((item) => item.required) && installations.filter((item) => item.required).every((item) => item.status === "installed"),
      target_process_match: processMatch,
      target_path_reached: validHits.length > 0,
      valid_invocation_count: validHits.length,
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
    facts.url_evidence_states = urlEvidenceStates(plan.candidates.find((candidate) => candidate.finding_candidate_id === probe.finding_candidate_id), probe, facts, canary);
    probes.push({
      probe_id: probe.probe_id,
      finding_candidate_id: probe.finding_candidate_id,
      execution_evidence_id: executionId,
      dynamic_evidence_ids: dynamicIds,
      facts,
      canary,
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
