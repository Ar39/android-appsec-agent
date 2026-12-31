#!/usr/bin/env python3
"""Reproduce WT-007 derived evidence from the existing run without device access.

Raw Probe/Frida/ASC/Session artifacts are read-only. Derived files are written only
below --output-dir (default: benchmark/wt-007/).
"""
import argparse
import hashlib
import json
import urllib.parse
from datetime import datetime
from pathlib import Path

RUN_ID = "run_20261231T023752Z_9282101e"
SERIAL = "9B071FFBA005TL"
PKG = "com.insecureshop"
EXPECTED_SHA = "a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd"
SUFFIX = "insecureshopapp.com"
EXPECTED_CONCLUSIONS = {
    "P": "POSITIVE_CONTROL_PASS",
    "N": "NEGATIVE_CONTROL_PASS",
    "B1": "CONFIRMED_SUFFIX_BYPASS_URL_LOAD",
    "B2": "CONFIRMED_SUFFIX_BYPASS_URL_LOAD",
}


def repo_root():
    for candidate in (Path.cwd(), *Path(__file__).resolve().parents):
        if (candidate / "runs").is_dir() and (candidate / "src" / "android_appsec").is_dir():
            return candidate
    raise RuntimeError("Cannot locate repository root")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_iso(value):
    return datetime.fromisoformat(value).timestamp() * 1000


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", help="Existing WT-007 run directory")
    parser.add_argument("--output-dir", help="Derived output directory")
    parser.add_argument("--apk", help="Fixed APK used only for local SHA256 verification")
    args = parser.parse_args()

    root = repo_root()
    run_dir = Path(args.run_dir).resolve() if args.run_dir else root / "runs" / RUN_ID
    output_dir = Path(args.output_dir).resolve() if args.output_dir else root / "benchmark" / "wt-007"
    apk = Path(args.apk).resolve() if args.apk else root / "InsecureShop.apk"
    run_prefix = str(run_dir.relative_to(root)) if run_dir.is_relative_to(root) else str(run_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    def load(rel):
        with (run_dir / rel).open(encoding="utf-8") as stream:
            return json.load(stream)

    def artifact(rel):
        return f"{run_prefix}/{rel}"

    def dump(name, value):
        with (output_dir / name).open("w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")

    plan = load("plans/probe_plan.json")
    manifest_xml = load("static/asc/raw/manifest.json")
    summary = load("static/asc/raw/s0_summary.json")
    disasm = load("static/asc/raw/disassemble_WebViewActivity_onCreate.json")
    saved_device = load("runtime/sessions/s0_device_verification.json")
    run_manifest = load("manifest.json")

    # Identity is verified from the local APK and saved S0 artifacts only.
    apk_sha = sha256(apk)
    identity = saved_device["device_identity"]
    package_identity = saved_device["apk_identity"]
    assert apk_sha == EXPECTED_SHA == summary["sha256"] == package_identity["apk_sha256_observed_after"]
    assert summary["package_name"] == PKG == manifest_xml["package_name"] == package_identity["package"]
    assert identity["serial"] == SERIAL == run_manifest["device"]["serial"]
    assert identity["android_version"] == run_manifest["device"]["android_version"] == "13"
    assert str(summary["target_sdk"]) == "29"

    instr = {item["offset"]: item for item in disasm["instructions"]}
    assert "insecureshopapp.com" in instr[418]["operands"]
    assert "endsWith$default" in instr[422]["operands"]
    assert "getQueryParameter" in instr[460]["operands"]
    assert "finish()V" in instr[476]["operands"]
    assert "WebView;->loadUrl" in instr[482]["operands"]
    static_confirmation = {
        "method": "com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V",
        "suffix_literal": SUFFIX,
        "case_sensitive": True,
        "query_param_initial_offset": 390,
        "ends_with_const_offset": 418,
        "ends_with_call_offset": 422,
        "accepted_branch_offset": 430,
        "accepted_reread_query_offset": 460,
        "null_finish_check_offset": 472,
        "finish_call_offset": 476,
        "load_url_call_offset": 482,
        "note": "The complete URL string is checked, not Uri.host. endsWith and Uri.getHost were not hooked.",
        "artifact": artifact("static/asc/raw/disassemble_WebViewActivity_onCreate.json"),
    }

    def event_ref(probe_id, index, event):
        # The two arrays have different containers and must never be conflated.
        return {
            "probe_artifact": artifact(f"runtime/probes/{probe_id}_attempt_0.json"),
            "probe_pointer": f"hook_hits[{index}]",
            "raw_frida_artifact": artifact(f"runtime/frida/{probe_id}_attempt_0_messages.json"),
            "raw_frida_pointer": f"structuredContent.result.messages[{index}]",
            "index": index,
            "seq": event.get("seq"),
            "timestamp": event.get("timestamp"),
            "method": event.get("payload", {}).get("method"),
            "mirror_exact_match": True,
        }

    correlations = []
    evidence_events = []
    for probe in plan["probes"]:
        pid = probe["probe_id"]
        label = probe["label"]
        result = load(f"runtime/probes/{pid}_attempt_0.json")
        hits = result["hook_hits"]
        raw_result = load(f"runtime/frida/{pid}_attempt_0_messages.json")["structuredContent"]["result"]
        raw_messages = raw_result["messages"]
        assert raw_result["messages_count"] == len(raw_messages) == len(hits)
        assert hits == raw_messages, f"Probe/raw event mismatch in {pid}"

        inner = probe["inner_url"]
        host = urllib.parse.urlsplit(inner).hostname
        endswith = inner.endswith(SUFFIX)
        decoded_outer = urllib.parse.unquote(probe["outer_deep_link"].split("url=", 1)[1])
        getdata = [(i, h) for i, h in enumerate(hits) if h.get("type") == "hook_invocation" and h["payload"].get("method") == "android.content.Intent.getData()"]
        queries = [(i, h) for i, h in enumerate(hits) if h.get("type") == "hook_invocation" and h["payload"].get("method") == "android.net.Uri.getQueryParameter(java.lang.String)" and h["payload"].get("args") == ["url"]]
        loads = [(i, h) for i, h in enumerate(hits) if h.get("type") == "hook_invocation" and h["payload"].get("method") == "android.webkit.WebView.loadUrl(java.lang.String)"]
        assert getdata and queries and loads

        outer_i, outer = getdata[0]
        query_i, query = queries[0]
        accepted_reread = queries[1] if len(queries) > 1 else None
        sink_i, sink = loads[0]
        outer_uri = outer["payload"].get("retval") or ""
        outer_parsed = urllib.parse.urlsplit(outer_uri)
        source_value = query["payload"].get("retval")
        sink_args = sink["payload"].get("args") or []
        sink_arg = sink_args[0] if sink_args else None
        sink_is_null = sink_arg is None or sink_arg == "null"
        sink_equals_inner = (not sink_is_null) and sink_arg == inner
        non_null_sink = not sink_is_null

        def has_oncreate(event):
            return any("com.insecureshop.WebViewActivity.onCreate" in frame for frame in event["payload"].get("backtrace", []))

        # Process identity: before AND after must identify the same app process.
        before = result.get("pid_before") or []
        after = result.get("pid_after") or []
        before_match = [x for x in before if x.get("pid") == result.get("frida_pid") and x.get("cmdline") == PKG]
        after_match = [x for x in after if x.get("pid") == result.get("frida_pid") and x.get("cmdline") == PKG]
        identity_keys = ("boot_id", "start_ticks", "cmdline", "pid")
        stable_identity = bool(before_match and after_match) and all(
            before_match[0].get(key) == after_match[0].get(key) for key in identity_keys
        )
        process_identity_verified = stable_identity and result.get("process_changed") is False
        process_identity = {
            "verified": process_identity_verified,
            "frida_pid": result.get("frida_pid"),
            "before": before_match[0] if before_match else None,
            "after": after_match[0] if after_match else None,
            "process_changed": result.get("process_changed"),
            "basis": "Matching PID/package before and after, identical boot_id/start_ticks, and process_changed=false",
        }

        # Thread consistency: compare event thread IDs only; never require threadId == PID.
        thread_ids = {
            "outer_getData": outer["payload"].get("threadId"),
            "initial_getQueryParameter": query["payload"].get("threadId"),
            "accepted_reread": accepted_reread[1]["payload"].get("threadId") if accepted_reread else None,
            "loadUrl": sink["payload"].get("threadId"),
        }
        observed_threads = [value for key, value in thread_ids.items() if value is not None]
        thread_consistency_verified = bool(observed_threads) and len(set(observed_threads)) == 1
        thread_check = {
            "verified": thread_consistency_verified,
            "thread_ids": thread_ids,
            "basis": "All required Source/Sink event threadId values are equal; equality with frida_pid is not required",
        }

        started_ms = parse_iso(result["started_at"])
        finished_ms = parse_iso(result["finished_at"])
        invocations = [(i, h) for i, h in enumerate(hits) if h.get("type") == "hook_invocation"]
        in_window = all(started_ms <= h["timestamp"] <= finished_ms for _, h in invocations)
        order_ok = outer["timestamp"] <= query["timestamp"] <= sink["timestamp"]
        trigger_stdout = result.get("trigger_stdout") or ""
        trigger_ok = result.get("trigger_status") == "success" and "Status: ok" in trigger_stdout and "com.insecureshop/.WebViewActivity" in trigger_stdout
        route_ok = outer_parsed.scheme == "insecureshop" and outer_parsed.hostname == "com.insecureshop" and outer_parsed.path == "/webview"
        decoded_ok = decoded_outer == inner
        source_value_ok = source_value == inner
        source_oncreate = has_oncreate(outer) and has_oncreate(query)
        sink_oncreate = has_oncreate(sink)
        branch = "ACCEPTED" if accepted_reread and non_null_sink and sink_equals_inner else ("REJECTED" if accepted_reread is None and sink_is_null else "UNKNOWN")

        checks = {
            "trigger_success": trigger_ok,
            "route_webview_confirmed": route_ok,
            "decoded_query_matches_inner": decoded_ok,
            "source_query_matches_inner": source_value_ok,
            "source_oncreate_frame": source_oncreate,
            "sink_oncreate_frame": sink_oncreate,
            "process_identity_verified": process_identity_verified,
            "thread_consistency_verified": thread_consistency_verified,
            "process_unchanged": result.get("process_changed") is False,
            "timestamp_order": order_ok,
            "events_within_probe_window": in_window,
            "exact_source_sink_equality": source_value_ok and sink_equals_inner,
            "non_null_sink": non_null_sink,
            "sink_is_null": sink_is_null,
            "raw_frida_mirror_exact_match": hits == raw_messages,
            "run_id_match": result.get("run_id") == RUN_ID,
            "device_match": result.get("device_id") == SERIAL,
        }
        common = [trigger_ok, route_ok, decoded_ok, source_value_ok, source_oncreate, sink_oncreate,
                  process_identity_verified, thread_consistency_verified, order_ok, in_window, hits == raw_messages]
        if label == "P":
            conclusion = "POSITIVE_CONTROL_PASS" if all(common + [sink_equals_inner, branch == "ACCEPTED"]) else "INCONCLUSIVE"
        elif label == "N":
            conclusion = "NEGATIVE_CONTROL_PASS" if all(common + [sink_is_null, not non_null_sink, branch == "REJECTED"]) else "INCONCLUSIVE"
        else:
            untrusted = host not in ("insecureshopapp.com", "www.insecureshopapp.com") and not host.endswith(".insecureshopapp.com")
            conclusion = "CONFIRMED_SUFFIX_BYPASS_URL_LOAD" if all(common + [sink_equals_inner, non_null_sink, branch == "ACCEPTED", endswith is True, untrusted]) else "INCONCLUSIVE"
        assert conclusion == EXPECTED_CONCLUSIONS[label], (label, conclusion, checks)

        selected = {
            "intent_getdata": (outer_i, outer),
            "uri_get_query_parameter": (query_i, query),
            "sink": (sink_i, sink),
        }
        if accepted_reread:
            selected["accepted_branch_reread"] = accepted_reread
        refs = {name: event_ref(pid, index, event) for name, (index, event) in selected.items()}
        for name, (index, event) in selected.items():
            evidence_events.append({
                "id": f"{pid}_{name}",
                "probe_id": pid,
                "label": label,
                "event_role": name,
                **refs[name],
                "args": event["payload"].get("args"),
                "retval": event["payload"].get("retval"),
                "thread_id": event["payload"].get("threadId"),
                "backtrace_top": event["payload"].get("backtrace", [])[:3],
            })

        correlations.append({
            "probe_id": pid,
            "label": label,
            "name": probe["name"],
            "nonce": probe["nonce"],
            "run_id": RUN_ID,
            "session_id": result.get("session_id"),
            "frida_session_id": result.get("frida_session_id"),
            "inner_url": inner,
            "outer_deep_link": probe["outer_deep_link"],
            "trigger_status": result.get("trigger_status"),
            "trigger_stdout": trigger_stdout,
            "trigger_stderr": result.get("trigger_stderr"),
            "static_derived": {
                "uri_host_static_expected": host,
                "endswith_static_expected": endswith,
                "note": "Derived from the complete inner URL, not direct Frida observations",
            },
            "branch_runtime_inference": branch,
            "branch_inference_basis": (
                "Second getQueryParameter read in the accepted if-block plus identical non-null loadUrl argument; endsWith itself was not hooked"
                if branch == "ACCEPTED" else
                "No accepted-branch re-read and loadUrl(null); finish() is statically inferred and was not hooked"
            ),
            "process_identity": process_identity,
            "thread_consistency": thread_check,
            "source_events": refs,
            "sink_event": refs["sink"],
            "sink_args": sink_args,
            "checks": checks,
            "conclusion": conclusion,
            "null_behavior": {
                "applicable": label == "N",
                "load_url_args_observed": sink_args,
                "interpretation": "Rejected branch: null sink is not the evil URL and is not treated as URL acceptance" if label == "N" else None,
            },
        })

    # Independently resolve every generated Probe/raw reference back to the actual event.
    for item in evidence_events:
        probe_doc = load(f"runtime/probes/{item['probe_id']}_attempt_0.json")
        raw_doc = load(f"runtime/frida/{item['probe_id']}_attempt_0_messages.json")
        i = item["index"]
        probe_event = probe_doc["hook_hits"][i]
        raw_event = raw_doc["structuredContent"]["result"]["messages"][i]
        assert probe_event == raw_event
        assert probe_event["payload"].get("method") == item["method"]
        assert probe_event.get("seq") == item["seq"] and probe_event.get("timestamp") == item["timestamp"]
        assert probe_event["payload"].get("threadId") == item["thread_id"]

    derived_time = max(load(f"runtime/probes/{p['probe_id']}_attempt_0.json")["finished_at"] for p in plan["probes"])
    limitations = [
        "Uri.getHost() is not called by the target and was not hooked; host values are static parses of the complete inner URL.",
        "StringsKt.endsWith$default was not directly hooked; accepted/rejected branches are inferred from re-read and non-null/null sink behavior plus static dataflow.",
        "finish() was not hooked; its Negative Control invocation is statically inferred.",
        "No root_invocation_id is available. Correlation uses exact values, independently verified process identity, equal event thread IDs, timestamp order and WebViewActivity.onCreate frames.",
        "threadId happens to equal frida_pid in this run, but this is not required or used as the thread consistency test.",
        "loadUrl proves only URL delivery to the WebView API, not DNS/page load, JavaScript execution, file disclosure, exfiltration or code execution.",
        "This is a benchmark-specific evidence analysis script, not generic cross-app detection logic or an independently accepted product capability.",
    ]
    validation = {
        "run_id": RUN_ID,
        "benchmark": "WT-007",
        "knowledge_id": "KVI-003",
        "derived_from_artifacts_at": derived_time,
        "target_identity": {
            "package": PKG,
            "apk_sha256": apk_sha,
            "target_sdk": summary["target_sdk"],
            "verified": True,
            "verification_basis": "Local APK SHA256 plus saved ASC/S0 identity; no fresh device call",
        },
        "device_identity": {
            **identity,
            "verification_basis": "Existing runtime/sessions/s0_device_verification.json and manifest.json; no fresh device call",
        },
        "static_confirmation": static_confirmation,
        "manifest_reachability": "PUBLIC_BY_LEGACY_INTENT_FILTER_DEFAULT",
        "probes": correlations,
        "overall": {
            "P": next(x for x in correlations if x["label"] == "P")["conclusion"],
            "N": next(x for x in correlations if x["label"] == "N")["conclusion"],
            "B1_success": next(x for x in correlations if x["label"] == "B1")["conclusion"] == EXPECTED_CONCLUSIONS["B1"],
            "B2_success": next(x for x in correlations if x["label"] == "B2")["conclusion"] == EXPECTED_CONCLUSIONS["B2"],
            "classification": {
                "expected_status": "VULNERABLE",
                "static_status": "CONFIRMED",
                "dynamic_status": "CONFIRMED_SUFFIX_BYPASS_URL_LOAD",
            },
        },
        "limitations": limitations,
    }
    dump("wt-007-validation.json", validation)
    dump("wt-007-correlation.json", validation)

    evidence_index = {
        "run_id": RUN_ID,
        "benchmark": "WT-007",
        "array_contract": {
            "probe": "runtime/probes/<probe>.json -> hook_hits[index]",
            "raw_frida": "runtime/frida/<messages>.json -> structuredContent.result.messages[index]",
            "mirror_verification": "Every referenced index resolves to identical event objects in both arrays",
        },
        "target_identity": validation["target_identity"],
        "device_identity": validation["device_identity"],
        "static_confirmation": static_confirmation,
        "events": evidence_events,
        "derived_artifacts": [
            "benchmark/wt-007/wt-007-validation.json",
            "benchmark/wt-007/wt-007-correlation.json",
            "benchmark/wt-007/wt-007-report.md",
        ],
    }
    dump("evidence-index.json", evidence_index)

    lines = [
        "# WT-007 Evidence Cleanup Report",
        "",
        "Generated only from existing run artifacts. No Pi, MCP workflow, ADB command or new dynamic test was executed.",
        "",
        "## 1. Conclusion and scope",
        "",
        "- Expected status: **VULNERABLE**",
        "- Static status: **CONFIRMED**",
        "- Dynamic status: **CONFIRMED_SUFFIX_BYPASS_URL_LOAD**",
        "- Scope: an attacker-controlled URL passes the incorrect complete-string suffix check and reaches `WebView.loadUrl`.",
        "- Not claimed: JavaScript execution, local-file disclosure, data exfiltration, arbitrary code execution, DNS/page-load success or application takeover.",
        "- This report does not independently accept generic detection capability or register WT-007 as formally accepted.",
        "",
        "## 2. Evidence array contract",
        "",
        "- Probe results: `runtime/probes/probe_<label>_attempt_0.json` → `hook_hits[index]`.",
        "- Raw Frida messages: `runtime/frida/probe_<label>_attempt_0_messages.json` → `structuredContent.result.messages[index]`.",
        "- The script verifies both arrays have equal lengths and that every referenced event is exactly identical in both arrays.",
        "- References are not interchangeable with `result.messages` at the JSON root or with a nonexistent `hits` key.",
        "",
        "## 3. Probe results",
        "",
        "| Probe | Result | Inner URL | Host (static) | endsWith (static) | Branch / Sink |",
        "|---|---|---|---|---|---|",
    ]
    for c in correlations:
        lines.append(f"| {c['label']} | **{c['conclusion']}** | `{c['inner_url']}` | `{c['static_derived']['uri_host_static_expected']}` | `{str(c['static_derived']['endswith_static_expected']).lower()}` | {c['branch_runtime_inference']} / `{c['sink_args']}` |")
    lines += [
        "",
        "Negative Control correctly observes `loadUrl(null)` after rejection; this is not treated as acceptance of the evil URL.",
        "",
        "## 4. Independent process and thread verification",
        "",
        "| Probe | Process identity | Thread consistency | frida_pid | Event thread IDs |",
        "|---|---|---|---|---|",
    ]
    for c in correlations:
        p = c["process_identity"]
        t = c["thread_consistency"]
        lines.append(f"| {c['label']} | `{p['verified']}` ({p['basis']}) | `{t['verified']}` ({t['basis']}) | `{p['frida_pid']}` | `{t['thread_ids']}` |")
    lines += [
        "",
        "Process identity and thread consistency are separate checks. `threadId == frida_pid` is not a validity requirement.",
        "",
        "## 5. Event references",
        "",
        "Every entry below has been resolved back to both original files and verified at the stated index.",
        "",
    ]
    for c in correlations:
        lines += [f"### Probe {c['label']}", ""]
        for item in (x for x in evidence_events if x["probe_id"] == c["probe_id"]):
            lines += [
                f"- **{item['event_role']}** — `{item['method']}`",
                f"  - Probe: `{item['probe_artifact']}` → `{item['probe_pointer']}`",
                f"  - Raw Frida: `{item['raw_frida_artifact']}` → `{item['raw_frida_pointer']}`",
                f"  - seq/timestamp/thread: `{item['seq']}` / `{item['timestamp']}` / `{item['thread_id']}`; exact mirror: `{item['mirror_exact_match']}`",
                f"  - args: `{item['args']}`; retval: `{item['retval']}`",
            ]
        lines.append("")
    lines += [
        "## 6. Limitations",
        "",
        *[f"- {item}" for item in limitations],
        "",
        "## 7. Reproduction",
        "",
        "```bash",
        "python3 benchmark/wt-007-analysis-script.py",
        "```",
        "",
        "Derived artifacts: `benchmark/wt-007/wt-007-validation.json`, `wt-007-correlation.json`, `evidence-index.json`, and this report.",
        "Original Probe/Frida/ASC/Session/manifest/planner artifacts are not rewritten by this script.",
    ]
    (output_dir / "wt-007-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    summary = f"""# WT-007 Run Summary

- expected_status: VULNERABLE
- static_status: CONFIRMED
- dynamic_status: CONFIRMED_SUFFIX_BYPASS_URL_LOAD
- P: POSITIVE_CONTROL_PASS
- N: NEGATIVE_CONTROL_PASS (loadUrl(null), not evil URL acceptance)
- B1: CONFIRMED_SUFFIX_BYPASS_URL_LOAD
- B2: CONFIRMED_SUFFIX_BYPASS_URL_LOAD

Scope is limited to an attacker-controlled URL passing the incorrect full-string suffix check and reaching WebView.loadUrl. No JavaScript, file disclosure, exfiltration or code-execution claim is made.

Corrected derived report: `benchmark/wt-007/wt-007-report.md`
Structured validation: `benchmark/wt-007/wt-007-validation.json`
Event index: `benchmark/wt-007/evidence-index.json`
"""
    (output_dir / "run-report.md").write_text(summary, encoding="utf-8")

    print(json.dumps({
        "status": "PASS",
        "run_id": RUN_ID,
        "output_dir": str(output_dir),
        "conclusions": {c["label"]: c["conclusion"] for c in correlations},
        "event_references_verified": len(evidence_events),
        "raw_mirror_arrays_exact": True,
        "process_identity_and_thread_checks_separate": True,
        "fresh_device_calls": 0,
        "expected_status": "VULNERABLE",
        "dynamic_status": "CONFIRMED_SUFFIX_BYPASS_URL_LOAD",
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
