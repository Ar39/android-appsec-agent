"""Verify traceability of a real run; this does not claim Pi LLM acceptance."""
from pathlib import Path
import json
import re
import sys

run = Path(sys.argv[1]).resolve()
checks = []
def check(name, condition, detail=""):
    checks.append({"check": name, "status": "PASS" if condition else "FAIL", "detail": detail})
    if not condition:
        raise AssertionError(f"{name}: {detail}")

manifest = json.loads((run / "manifest.json").read_text())
check("all planner phases completed", all(manifest["phases"][p]["status"] == "completed" for p in ("S0", "S1", "S2", "S4", "REPORT")))
check("S3 executed without total blockage", manifest["phases"]["S3"]["status"] == "completed")
summary = json.loads((run / "static/asc/raw/s0_summary.json").read_text())
asc_package = summary["raw_result"]["structuredContent"]["package_name"]
asc_hash = summary["raw_result"]["structuredContent"]["sha256"]
check("ASC result matches target APK", asc_package == manifest["target"]["package"] and asc_hash == manifest["target"]["apk_sha256"])
methods_doc = json.loads((run / "static/asc/webview_methods.json").read_text())
method_ids = {m["method_id"] for m in methods_doc["methods"]}
check("method disassembly artifacts present", all((run / m["disassembly_artifact"]).is_file() for m in methods_doc["methods"] if m["reference_key"] == "loadUrl"))
plan = json.loads((run / "plans/probe_plan.json").read_text())
check("every probe references real static method IDs", all(ref in method_ids for p in plan["probes"] for ref in p["static_evidence_refs"] if ref.startswith("sm_")))
probe_docs = {}
for path in (run / "runtime/probes").glob("probe_*_attempt_*.json"):
    if any(path.name.endswith(suffix) for suffix in ("_before.json", "_after.json", "_trigger.json", "_process_change.json")):
        continue
    value = json.loads(path.read_text())
    probe_docs[value["probe_id"]] = value
check("all planned probes have results", set(probe_docs) == {p["probe_id"] for p in plan["probes"]})
check("business triggers are traceable", all(probe_docs[p["probe_id"]]["trigger_status"] == "success" for p in plan["probes"]))
invocations = [hit for doc in probe_docs.values() for hit in doc["hook_hits"] if hit.get("type") == "hook_invocation"]
check("real Frida method invocations captured", len(invocations) >= 1)
check("Frida evidence bundles exported", len(list((run / "runtime/frida").glob("*_evidence.json"))) == len(plan["probes"]))
release = json.loads((run / "runtime/sessions/release.json").read_text())
check("device lease released", release["status"] == "success" and release["session"]["state"] == "released")
findings_doc = json.loads((run / "findings/findings.json").read_text())
required = {"finding_id", "vulnerability_type", "title", "severity", "confidence", "affected_component", "description", "static_evidence", "dynamic_evidence", "verification_steps", "limitations", "status"}
for finding in findings_doc["findings"]:
    check(f"{finding['finding_id']} contract", required <= set(finding))
    check(f"{finding['finding_id']} valid status", finding["status"] in {"VULNERABLE", "NOT_VULNERABLE", "INCONCLUSIVE", "BLOCKED", "NOT_REACHED"})
    for evidence in finding["dynamic_evidence"]:
        source = json.loads((run / evidence["artifact_path"]).read_text())
        match = re.fullmatch(r"hook_hits\[(\d+)\]", evidence["pointer"])
        check(f"{finding['finding_id']} dynamic pointer format", bool(match))
        hit = source["hook_hits"][int(match.group(1))]
        check(f"{finding['finding_id']} evidence is invocation", hit.get("type") == "hook_invocation")
url_findings = [f for f in findings_doc["findings"] if f["vulnerability_type"] == "untrusted_webview_url"]
check("both reachable URL findings have dynamic evidence", len(url_findings) == 2 and all(f["status"] == "VULNERABLE" and f["dynamic_evidence"] for f in url_findings))
ssl_probe = probe_docs.get("probe_003")
check("unreached SSL probe is not claimed as dynamic pass", ssl_probe and ssl_probe["status"] == "NOT_REACHED" and not any(h.get("type") == "hook_invocation" for h in ssl_probe["hook_hits"]))
check("report generated", (run / "report/report.md").stat().st_size > 0)
result = {"scope": "PLANNER_LIVE_DEVICE_NOT_PI_LLM_ACCEPTANCE", "run_id": manifest["run_id"], "status": "PASS", "checks": checks}
out = run / "evidence/acceptance-checks.json"
out.write_text(json.dumps(result, indent=2) + "\n")
print(json.dumps({"status": "PASS", "run_id": manifest["run_id"], "checks": len(checks), "scope": result["scope"], "artifact": str(out)}, indent=2))
