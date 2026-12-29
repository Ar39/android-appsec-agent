import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const now = () => new Date().toISOString();
const DIRECTORIES = [
  "static/asc/raw", "plans", "runtime/sessions", "runtime/probes",
  "runtime/frida", "evidence", "findings", "report", "logs",
];

export function sha256File(filePath) {
  const hash = createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

export class ArtifactStore {
  constructor(projectRoot, runId) {
    this.projectRoot = projectRoot;
    this.runId = runId;
    this.runRoot = path.join(projectRoot, "runs", runId);
    this.sequence = 0;
  }

  static create(projectRoot) {
    const stamp = now().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
    fs.mkdirSync(path.join(projectRoot, "runs"), { recursive: true });
    const runId = `run_${stamp}_${randomBytes(4).toString("hex")}`;
    const store = new ArtifactStore(projectRoot, runId);
    fs.mkdirSync(store.runRoot, { recursive: false });
    for (const directory of DIRECTORIES) {
      fs.mkdirSync(path.join(store.runRoot, directory), { recursive: true });
    }
    const lock = fs.openSync(path.join(store.runRoot, ".run.lock"), "wx");
    fs.writeFileSync(lock, JSON.stringify({ run_id: runId, pid: process.pid, created_at: now() }));
    store.lockHandle = lock;
    return store;
  }

  resolve(relativePath) {
    const target = path.resolve(this.runRoot, relativePath);
    if (target !== this.runRoot && !target.startsWith(this.runRoot + path.sep)) {
      throw new Error("artifact path escapes run directory");
    }
    return target;
  }

  writeJson(relativePath, payload, sourceTool = "pi-planner") {
    const target = this.resolve(relativePath);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    const value = { ...payload, created_at: payload.created_at || now(), source_tool: sourceTool };
    const temporary = `${target}.${process.pid}.${this.sequence++}.tmp`;
    fs.writeFileSync(temporary, JSON.stringify(value, null, 2) + "\n");
    fs.renameSync(temporary, target);
    return relativePath;
  }

  writeText(relativePath, text) {
    const target = this.resolve(relativePath);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, text);
    return relativePath;
  }

  readJson(relativePath) {
    return JSON.parse(fs.readFileSync(this.resolve(relativePath), "utf8"));
  }

  updateJson(relativePath, updates, sourceTool = "pi-planner") {
    const previous = this.readJson(relativePath);
    return this.writeJson(relativePath, { ...previous, ...updates, updated_at: now() }, sourceTool);
  }

  log(event, details = {}) {
    const line = { timestamp: now(), run_id: this.runId, event, ...details };
    fs.appendFileSync(this.resolve("logs/planner.jsonl"), JSON.stringify(line) + "\n");
  }

  initializeManifest(target, device) {
    const phases = Object.fromEntries(
      ["S0", "S1", "S2", "S3", "S4", "REPORT"].map((name) => [name, { status: "pending" }]),
    );
    this.writeJson("manifest.json", {
      run_id: this.runId,
      contract_version: "1.1",
      target,
      device,
      tools: { asc: {}, frida: {}, session_trigger: { version: "0.1.0" } },
      status: "running",
      phases,
    });
  }

  setPhase(phase, status, details = {}) {
    const manifest = this.readJson("manifest.json");
    manifest.phases[phase] = {
      ...manifest.phases[phase], status, ...details,
      ...(status === "running" ? { started_at: now() } : { finished_at: now() }),
    };
    if (["blocked", "failed"].includes(status) && manifest.status === "running") {
      manifest.status = status;
    }
    this.writeJson("manifest.json", manifest);
    this.log("phase", { phase, status, ...details });
  }

  finish(status, details = {}) {
    this.updateJson("manifest.json", { status, ...details });
  }

  close() {
    if (this.lockHandle !== undefined) {
      fs.closeSync(this.lockHandle);
      this.lockHandle = undefined;
    }
    fs.rmSync(this.resolve(".run.lock"), { force: true });
  }
}
