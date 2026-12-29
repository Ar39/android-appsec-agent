import path from "node:path";

export class SessionError extends Error {
  constructor(result) {
    super(result?.error || "Session/Trigger command failed");
    this.code = result?.error_code || "session_error";
    this.result = result;
  }
}

export class SessionRunner {
  constructor(pi, store) {
    this.pi = pi;
    this.store = store;
    this.script = path.join(store.projectRoot, "src", "android_appsec", "cli.py");
  }

  async call(command, args, artifactPath, options = {}) {
    const result = await this.pi.exec("python3", [this.script, command, ...args], {
      cwd: this.store.projectRoot,
      timeout: options.timeoutMs || 45_000,
      signal: options.signal,
      maxBuffer: 4 * 1024 * 1024,
    });
    let parsed;
    try { parsed = JSON.parse(result.stdout); } catch {
      parsed = { status: "failed", error_code: "invalid_cli_output", error: result.stdout || result.stderr };
    }
    parsed.process = { exit_code: result.code, killed: result.killed, truncated: result.truncated, stderr: result.stderr };
    if (artifactPath) this.store.writeJson(artifactPath, parsed, "session-trigger");
    this.store.log("session_command", { command, status: parsed.status, artifact_path: artifactPath, exit_code: result.code });
    if (result.code !== 0 && !options.allowFailure) throw new SessionError(parsed);
    return parsed;
  }

  discover() {
    return this.call("discover", [], "runtime/sessions/s0_devices.json");
  }

  checkTarget(serial, packageName) {
    return this.call("check-target", ["--device-serial", serial, "--package", packageName], "runtime/sessions/s0_target.json");
  }

  acquire(serial, packageName, round = 0) {
    return this.call("acquire", [
      "--runs-root", path.join(this.store.projectRoot, "runs"),
      "--run-id", this.store.runId,
      "--device-serial", serial,
      "--package", packageName,
      "--lease-seconds", "120",
    ], round ? `runtime/sessions/acquire_round_${round}.json` : "runtime/sessions/acquire.json");
  }

  leaseArgs(lease) {
    return [
      "--runs-root", path.join(this.store.projectRoot, "runs"),
      "--run-id", this.store.runId,
      "--device-serial", lease.device_serial,
      "--session-id", lease.session_id,
      `--lease-token=${lease.lease_token}`,
      "--fencing-token", String(lease.fencing_token),
    ];
  }

  renew(lease) {
    return this.call("renew", [...this.leaseArgs(lease), "--lease-seconds", "120"]);
  }

  release(lease, round = 0) {
    return this.call("release", this.leaseArgs(lease), round ? `runtime/sessions/release_round_${round}.json` : "runtime/sessions/release.json", { allowFailure: true });
  }

  snapshot(lease, packageName, artifactPath) {
    return this.call("snapshot", [...this.leaseArgs(lease), "--package", packageName], artifactPath);
  }

  trigger(lease, packageName, spec, artifactPath) {
    return this.call("trigger", [
      ...this.leaseArgs(lease), "--package", packageName, "--spec-json", JSON.stringify(spec),
    ], artifactPath, { timeoutMs: 45_000 });
  }

  compare(lease, before, after, artifactPath) {
    return this.call("compare-processes", [
      ...this.leaseArgs(lease), "--before-json", JSON.stringify(before), "--after-json", JSON.stringify(after),
    ], artifactPath);
  }
}
