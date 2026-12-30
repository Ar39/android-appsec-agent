import { fixedTemplateMethods, getHookTemplate } from "./template-registry.js";
import { mcpResultText } from "./mcp.js";
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function unwrap(data) { return data?.result || data; }
function recursiveValue(value, key) {
  if (!value || typeof value !== "object") return undefined;
  if (value[key] !== undefined && (typeof value[key] !== "object" || value[key] === null)) return value[key];
  for (const child of Object.values(value)) {
    if (child && typeof child === "object") {
      const found = recursiveValue(child, key);
      if (found !== undefined) return found;
    }
  }
  return undefined;
}
function messagesFrom(data) {
  if (!valueIsObject(data)) return [];
  if (Array.isArray(data.messages)) return data.messages;
  for (const value of Object.values(data)) {
    if (valueIsObject(value)) {
      const messages = messagesFrom(value);
      if (messages.length) return messages;
    }
  }
  return [];
}
function valueIsObject(value) { return value && typeof value === "object"; }
function errorText(raw) { return mcpResultText(raw) || "Frida tool failed"; }

function verifyTemplate(hook) {
  const template = getHookTemplate(hook.template_id);
  if (fixedTemplateMethods(template).includes(hook.method)) return template;
  const staticAllowed = template.methods.some((method) => method.allow_static_method_refs);
  if (staticAllowed && hook.static_evidence_ref && !hook.method.includes("{{")) return template;
  throw new Error(`Hook method is not authorized by ${hook.template_id}`);
}

export async function runDynamicProbes({ bridge, sessionRunner, store, serial, packageName, probes, signal, round = 0 }) {
  let lease;
  const results = [];
  try {
    const acquired = await sessionRunner.acquire(serial, packageName, round);
    lease = acquired.session;
    store.updateJson("manifest.json", { session: { session_id: lease.session_id, fencing_token: lease.fencing_token } });
    const devices = await bridge.call("frida", "list_devices", { response_format: "json" }, round ? `runtime/frida/devices_round_${round}.json` : "runtime/frida/devices.json");
    const deviceList = unwrap(devices.data).devices || [];
    if (!deviceList.some((device) => device.id === serial)) {
      throw new Error(`Frida device ${serial} is not available; refusing to fall back to another device`);
    }

    for (const probe of probes) {
      if (signal?.aborted) throw new Error("run aborted");
      try {
        const renewed = await sessionRunner.renew(lease);
        lease = renewed.session;
      } catch (error) {
        const blockedResult = blockedProbe(store, probe, lease, `Lease renewal failed: ${error}`);
        const artifactPath = `runtime/probes/${probe.probe_id}_blocked.json`;
        store.writeJson(artifactPath, blockedResult);
        blockedResult.artifact_path = artifactPath;
        results.push(blockedResult);
        continue;
      }
      let result = await executeProbe({ bridge, sessionRunner, store, lease, serial, packageName, probe });
      if ((result.process_changed || result.limitations.some((item) => item.includes("SESSION_NOT_FOUND"))) && !result.hook_hits.some((hit) => hit?.type === "hook_invocation") && result.retry_count === 0) {
        store.log("process_restart_decision", { probe_id: probe.probe_id, decision: "retry_once", session_id: lease.session_id });
        result.limitations.push("Process identity changed; Planner authorized exactly one re-attach and re-trigger.");
        const retry = await executeProbe({ bridge, sessionRunner, store, lease, serial, packageName, probe, retryCount: 1 });
        retry.first_attempt_artifact = result.artifact_path;
        result = retry;
      }
      results.push(result);
    }
  } catch (error) {
    for (const probe of probes.slice(results.length)) {
      const blockedResult = blockedProbe(store, probe, lease, String(error));
      const artifactPath = `runtime/probes/${probe.probe_id}_blocked.json`;
      store.writeJson(artifactPath, blockedResult);
      blockedResult.artifact_path = artifactPath;
      results.push(blockedResult);
    }
    store.log("dynamic_blocked", { error: String(error) });
  } finally {
    if (lease) {
      const released = await sessionRunner.release(lease, round);
      if (released.status !== "success") store.log("lease_release_failed", { result: released });
    }
  }
  return { lease, results };
}

function blockedProbe(store, probe, lease, error) {
  const result = {
    probe_id: probe.probe_id,
    run_id: store.runId,
    session_id: lease?.session_id || null,
    pid_before: [], pid_after: [],
    hook_status: "blocked", hook_hits: [],
    trigger_status: "blocked", process_changed: false,
    artifact_paths: [], limitations: [error], retry_count: 0,
    status: "BLOCKED",
  };
  return result;
}

async function executeProbe({ bridge, sessionRunner, store, lease, serial, packageName, probe, retryCount = 0 }) {
  const prefix = `runtime/probes/${probe.probe_id}_attempt_${retryCount}`;
  const artifactPaths = [];
  let fridaSessionId;
  let fridaPid;
  let spawnedPid;
  const startedAt = new Date().toISOString();
  let before = { processes: [], limitations: [] };
  let after = { processes: [], limitations: [] };
  let installations = [];
  let hookHits = [];
  let triggerStatus = "not_run";
  let processChanged = false;
  let processChange = null;
  let afterCaptured = false;
  const limitations = [];
  let terminalStatus = "INCONCLUSIVE";

  const call = async (tool, args, suffix, options = {}) => {
    const result = await bridge.call("frida", tool, args, `runtime/frida/${probe.probe_id}_attempt_${retryCount}_${suffix}.json`, options);
    if (result.artifact_path) artifactPaths.push(result.artifact_path);
    return result;
  };

  try {
    before = await sessionRunner.snapshot(lease, packageName, `${prefix}_before.json`);
    artifactPaths.push(`${prefix}_before.json`);
    const processesResult = await call("list_processes", { device_id: serial, response_format: "json" }, "processes");
    const processes = unwrap(processesResult.data).processes || [];
    const runningProcess = before.processes.find((process) => process.cmdline === packageName);
    // Frida may display a friendly app name (for example "InsecureShop")
    // instead of the package. Use the lease-protected /proc identity snapshot
    // to avoid spawning over an already running target.
    if (!runningProcess) {
      const spawned = await call("spawn_process", { program: packageName, device: serial, response_format: "json" }, "spawn");
      spawnedPid = recursiveValue(spawned.data, "pid");
      fridaSessionId = recursiveValue(spawned.data, "session_id");
      if (!spawnedPid || !fridaSessionId) throw new Error(`Frida spawn returned no PID/session_id: ${errorText(spawned.raw)}`);
      fridaPid = spawnedPid;
      // spawn_process already owns an attached Frida session. Attaching the
      // same PID again creates a second session and can crash the target.
    } else {
      const attached = await call("attach_process", {
        target: runningProcess.pid, device: serial, response_format: "json",
      }, "attach");
      fridaSessionId = recursiveValue(attached.data, "session_id");
      if (!fridaSessionId) throw new Error(`Frida attach returned no session_id: ${errorText(attached.raw)}`);
      fridaPid = recursiveValue(attached.data, "pid") || runningProcess.pid;
    }

    for (const hook of probe.hook_targets) {
      const template = verifyTemplate(hook);
      const installed = await call("hook_method", {
        target: packageName,
        session_id: fridaSessionId,
        device: serial,
        method: hook.method,
        log_args: template.capture.log_args,
        log_retval: template.capture.log_retval,
        log_backtrace: template.capture.log_backtrace,
        spawn: false,
        response_format: "json",
      }, `hook_${hook.template_id}`, { allowError: true });
      const active = unwrap(installed.data).status === "active";
      const installation = {
        template_id: hook.template_id,
        method: hook.method,
        event_role: hook.event_role || "sink",
        evidence_role: hook.evidence_role,
        required: hook.required,
        status: installed.is_error || !active ? "failed" : "installed",
        hook_id: recursiveValue(installed.data, "hook_id") || null,
        script_id: recursiveValue(installed.data, "script_id") || null,
        error: installed.is_error ? installed.error || errorText(installed.raw) : null,
        artifact_path: installed.artifact_path,
      };
      installations.push(installation);
      if (installation.status === "failed") installation.error ||= "Frida did not return active Hook status";
      if (installation.status === "failed" && hook.required) throw new Error(`Required Hook failed: ${installation.error}`);
      if (installation.status === "failed") limitations.push(`Optional Hook ${hook.method} failed: ${installation.error}`);
    }

    const initialMessages = await call("get_messages", { session_id: fridaSessionId, limit: 1, response_format: "json" }, "messages_initial");
    const cursor = recursiveValue(initialMessages.data, "last_index") || 0;
    if (spawnedPid) {
      await call("resume_process", { pid: spawnedPid, device: serial, response_format: "json" }, "resume");
    }
    const triggered = await sessionRunner.trigger(lease, packageName, probe.trigger, `${prefix}_trigger.json`);
    artifactPaths.push(`${prefix}_trigger.json`);
    triggerStatus = triggered.trigger_status;
    await wait(2500);
    const messages = await call("get_messages", { session_id: fridaSessionId, since: cursor, limit: 500, response_format: "json" }, "messages");
    hookHits = messagesFrom(messages.data);
    const nextCursor = recursiveValue(messages.data, "last_index") || cursor;
    // SSL proceed and renderer callbacks can arrive just after the first page.
    await wait(750);
    const lateMessages = await call("get_messages", { session_id: fridaSessionId, since: nextCursor, limit: 500, response_format: "json" }, "messages_late");
    hookHits.push(...messagesFrom(lateMessages.data));

    after = await sessionRunner.snapshot(lease, packageName, `${prefix}_after.json`);
    afterCaptured = true;
    artifactPaths.push(`${prefix}_after.json`);
    processChange = await sessionRunner.compare(lease, before, after, `${prefix}_process_change.json`);
    artifactPaths.push(`${prefix}_process_change.json`);
    processChanged = processChange.process_changed;
    if (processChanged) {
      const status = await call("get_status", { response_format: "json" }, "status_after_restart", { allowError: true });
      limitations.push("Process identity changed; Frida recent_detaches/status captured for Planner review.");
      if (status.is_error) limitations.push("Failed to obtain Frida status after process change.");
    }
    const exported = await call("export_evidence_bundle", {
      session_id: fridaSessionId,
      out_path: store.resolve(`runtime/frida/${probe.probe_id}_attempt_${retryCount}_evidence.json`),
      format: "json", limit: 1000, response_format: "json",
    }, "evidence_export", { allowError: true });
    if (exported.is_error) limitations.push(`Evidence bundle export failed: ${exported.error || errorText(exported.raw)}`);
    else artifactPaths.push(`runtime/frida/${probe.probe_id}_attempt_${retryCount}_evidence.json`);
    terminalStatus = hookHits.some((hit) => hit?.type === "hook_invocation") ? "REACHED" : "NOT_REACHED";
  } catch (error) {
    limitations.push(String(error));
    terminalStatus = /lease|device|session|Frida|Hook|spawn|attach/i.test(String(error)) ? "BLOCKED" : "NOT_REACHED";
    if (triggerStatus === "not_run" && terminalStatus !== "BLOCKED") triggerStatus = "failed";
    if (!afterCaptured) {
      try {
        after = await sessionRunner.snapshot(lease, packageName, `${prefix}_after.json`);
        afterCaptured = true;
        artifactPaths.push(`${prefix}_after.json`);
        processChange = await sessionRunner.compare(lease, before, after, `${prefix}_process_change.json`);
        artifactPaths.push(`${prefix}_process_change.json`);
        processChanged = processChange.process_changed;
      } catch (snapshotError) {
        limitations.push(`Post-error process snapshot failed: ${snapshotError}`);
      }
    }
    if (String(error).includes("SESSION_NOT_FOUND") || processChanged) {
      const status = await call("get_status", { response_format: "json" }, "status_after_session_loss", { allowError: true });
      if (status.is_error) limitations.push("Failed to obtain Frida status after session loss.");
    }
  } finally {
    if (fridaSessionId) {
      const detached = await call("detach_session", { session_id: fridaSessionId, response_format: "json" }, "detach", { allowError: true });
      if (detached.is_error) limitations.push(`Frida detach failed: ${detached.error || errorText(detached.raw)}`);
    }
  }

  const requiredHooks = installations.filter((item) => item.required);
  const hookStatus = installations.length === 0 ? "not_installed" :
    requiredHooks.some((item) => item.status === "failed") ? "failed" :
    installations.some((item) => item.status === "failed") ? "partial" : "installed";
  const result = {
    probe_id: probe.probe_id,
    run_id: store.runId,
    started_at: startedAt,
    finished_at: new Date().toISOString(),
    session_id: lease.session_id,
    frida_session_id: fridaSessionId || null,
    frida_pid: fridaPid || null,
    device_id: serial,
    pid_before: before.processes || [],
    pid_after: after.processes || [],
    hook_status: hookStatus,
    hook_installations: installations,
    hook_hits: hookHits,
    trigger_status: triggerStatus,
    process_changed: processChanged,
    process_change: processChange,
    artifact_paths: artifactPaths,
    limitations: [...limitations, ...(before.limitations || []), ...(after.limitations || [])],
    retry_count: retryCount,
    status: terminalStatus,
  };
  const resultPath = `${prefix}.json`;
  store.writeJson(resultPath, result, "pi-planner");
  result.artifact_path = resultPath;
  return result;
}

export { messagesFrom, recursiveValue, verifyTemplate };
