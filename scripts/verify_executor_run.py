from pathlib import Path
import json
import sys

run = Path(sys.argv[1]).resolve()
manifest = json.loads((run / "manifest.json").read_text())
assert manifest["test_scope"] == "REAL_DEVICE_EXECUTOR_FIXTURE_NOT_LLM"
assert all(manifest["phases"][p]["status"] == "completed" for p in ("S0", "S1", "S2", "S3", "S4", "REPORT"))
validation = json.loads((run / "evidence/executor_validation.json").read_text())
assert validation["target_identity"]["verified"]
assert len(validation["probes"]) == 3
by_id = {p["probe_id"]: p for p in validation["probes"]}
assert by_id["probe_001"]["canary"]["status"] == "MATCHED"
assert by_id["probe_002"]["canary"]["status"] == "MATCHED"
assert by_id["probe_001"]["source_sink_correlation"]["status"] == "INVOCATION_CONTEXT_UNAVAILABLE"
assert by_id["probe_002"]["source_sink_correlation"]["status"] == "INVOCATION_CONTEXT_UNAVAILABLE"
assert "invocation_id" not in by_id["probe_001"]["source_sink_correlation"]
assert "invocation_id" not in by_id["probe_002"]["source_sink_correlation"]
assert by_id["probe_003"]["facts"]["target_path_reached"] is False
assert all(p["facts"]["full_path_reached"] is False for p in validation["probes"])
assert by_id["probe_001"]["source_sink_correlation"]["source_event_id"]
assert by_id["probe_001"]["source_sink_correlation"]["sink_event_id"]
assert by_id["probe_002"]["source_sink_correlation"]["source_event_id"]
assert by_id["probe_002"]["source_sink_correlation"]["sink_event_id"]
assert all(not p["conflicts"] for p in validation["probes"])
ssl_evidence = [e for e in validation["evidence_catalog"].values() if e.get("reference_key") == "sslProceed"]
assert any(e.get("method_level_proceed_verified") and e.get("ssl_control_flow", {}).get("state") == "UNCONDITIONAL_PROCEED" for e in ssl_evidence)
registration_evidence = [e for e in validation["evidence_catalog"].values() if e.get("client_registrations")]
assert any(r.get("verified") and r.get("webview_instance", {}).get("verified") for e in registration_evidence for r in e["client_registrations"])
assert any(r.get("extra_key") == "extra_intent" and r.get("verified") and r.get("evidence_status") == "VERIFIED" for e in validation["evidence_catalog"].values() for r in e.get("intent_redirections", []))
assert any(e.get("reference_key") == "setAllowUniversalAccessFromFileURLs" for e in validation["evidence_catalog"].values())
assert all(p["facts"]["adb_trigger_is_not_external_reachability"] for p in validation["probes"])
findings = json.loads((run / "findings/findings.json").read_text())
assert findings["findings"] == []
for probe in validation["probes"]:
    for evidence_id in probe["dynamic_evidence_ids"]:
        evidence = validation["evidence_catalog"][evidence_id]
        source = json.loads((run / evidence["artifact_path"]).read_text())
        index = int(evidence["pointer"].split("[")[1].split("]")[0])
        assert source["hook_hits"][index]["type"] == "hook_invocation"
result = {"scope": "REAL_DEVICE_EXECUTOR_FIXTURE_NOT_LLM", "run_id": manifest["run_id"], "status": "PASS", "checks": 24}
(run / "evidence/executor-acceptance-checks.json").write_text(json.dumps(result, indent=2) + "\n")
print(json.dumps(result, indent=2))
