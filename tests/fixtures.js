export const apkHash = "a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd";

export function staticFixture() {
  return {
    apk_summary: { package_name: "com.insecureshop", sha256: apkHash },
    manifest: {
      package_name: "com.insecureshop", target_sdk: "29",
      xml: '<activity android:name="com.insecureshop.WebViewActivity"><data android:scheme="insecureshop" android:host="com.insecureshop"/></activity><activity android:name="com.insecureshop.WebView2Activity"><action android:name="com.insecureshop.action.WEBVIEW"/></activity>',
      components: [
        { kind: "activity", name: "com.insecureshop.WebViewActivity", exported: null, intent_actions: ["android.intent.action.VIEW"] },
        { kind: "activity", name: "com.insecureshop.WebView2Activity", exported: null, intent_actions: ["com.insecureshop.action.WEBVIEW"] },
        { kind: "activity", name: "com.insecureshop.PrivateActivity", exported: false, intent_actions: [] },
      ],
    },
    methods: [
      { method_id: "sm_001", reference_key: "loadUrl", api: "android.webkit.WebView.loadUrl", class_name: "com.insecureshop.WebViewActivity", method_name: "onCreate", descriptor: "(Landroid/os/Bundle;)V", artifact_path: "static/ref1.json", source_artifact: "static/source1.json", evidence: [{ target_name: "loadUrl" }] },
      { method_id: "sm_002", reference_key: "loadUrl", api: "android.webkit.WebView.loadUrl", class_name: "com.insecureshop.WebView2Activity", method_name: "onCreate", descriptor: "(Landroid/os/Bundle;)V", artifact_path: "static/ref2.json", source_artifact: "static/source2.json", evidence: [{ target_name: "loadUrl" }] },
      { method_id: "sm_003", reference_key: "sslProceed", api: "android.webkit.SslErrorHandler.proceed", class_name: "com.insecureshop.util.CustomWebViewClient", method_name: "onReceivedSslError", descriptor: "(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V", ssl_control_flow: { state: "UNCONDITIONAL_PROCEED", evidence: [] }, artifact_path: "static/ref3.json", source_artifact: "static/source3.json", disassembly_artifact: "static/dis3.json", evidence: [{ target_name: "proceed" }] },
      { method_id: "sm_004", reference_key: "setWebViewClient", api: "android.webkit.WebView.setWebViewClient", class_name: "com.insecureshop.WebViewActivity", method_name: "onCreate", descriptor: "(Landroid/os/Bundle;)V", artifact_path: "static/ref4.json", source_artifact: "static/source1.json", client_registrations: [{ client_class: "com.insecureshop.util.CustomWebViewClient", verified: true, client_instance: { verified: true }, webview_instance: { verified: true, register: "v0" } }], evidence: [{ target_name: "setWebViewClient" }] },
      { method_id: "sm_005", reference_key: "setAllowUniversalAccessFromFileURLs", api: "android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs", class_name: "com.insecureshop.WebViewActivity", method_name: "onCreate", descriptor: "(Landroid/os/Bundle;)V", artifact_path: "static/ref5.json", source_artifact: "static/source1.json", evidence: [{ target_name: "setAllowUniversalAccessFromFileURLs" }] },
      { method_id: "sm_006", reference_key: "uriGetQueryParameter", api: "android.net.Uri.getQueryParameter", class_name: "com.insecureshop.WebViewActivity", method_name: "onCreate", descriptor: "(Landroid/os/Bundle;)V", artifact_path: "static/ref6.json", source_artifact: "static/source1.json", evidence: [{ target_name: "getQueryParameter" }] },
    ],
    sources: {
      "com.insecureshop.WebViewActivity": 'protected void onCreate(android.os.Bundle b) { getIntent().getData().getQueryParameter("url"); setWebViewClient(new CustomWebViewClient()); webView.loadUrl(url); }',
      "com.insecureshop.WebView2Activity": 'protected void onCreate(android.os.Bundle b) { getIntent().getStringExtra("url"); webView.loadUrl(url); }',
      "com.insecureshop.util.CustomWebViewClient": "public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) { h.proceed(); }",
    },
    observations: [],
    callGraphEntries: [],
  };
}

export function plannerOutputFixture() {
  const common = {
    source: "DeepLink url query parameter",
    sink: "android.webkit.WebView.loadUrl",
    attack_path: "external DeepLink -> getQueryParameter -> loadUrl",
    preconditions: ["targetSdk 29 manifest reachability"],
    static_evidence_refs: ["sm_001", "sm_006"],
    entry_component: "com.insecureshop.WebViewActivity",
    external_attack_claimed: true,
    manifest_reachability: "PUBLIC",
  };
  return {
    attack_surface: "Exported WebView deep link and custom SSL client",
    candidates: [{
      ...common,
      finding_candidate_id: "candidate_url",
      vulnerability_type: "untrusted_webview_url",
      affected_component: "com.insecureshop.WebViewActivity",
    }],
    probes: [{
      finding_candidate_id: "candidate_url",
      attack_surface: "DeepLink WebView",
      source: common.source,
      sink: common.sink,
      attack_path: common.attack_path,
      preconditions: common.preconditions,
      static_evidence_refs: ["sm_001", "sm_006"],
      sink_static_evidence_refs: ["sm_001"],
      source_observation: { template_id: "H04_URL_SOURCE", template_parameters: { methods: ["android.net.Uri.getQueryParameter(java.lang.String)"] }, static_evidence_refs: ["sm_006"] },
      template_id: "H03_URL_LOAD",
      template_parameters: { methods: ["android.webkit.WebView.loadUrl(java.lang.String)"] },
      canary_profile: "WEB",
      trigger: { type: "deeplink", activity: "com.insecureshop.WebViewActivity", value: "insecureshop://com.insecureshop/web?url={{CANARY_URL_ENCODED}}" },
      expected_evidence: ["exact canary loadUrl"],
      success_criteria: ["exact unique canary in loadUrl args"],
      coverage_limitations: ["one deep link path only"],
    }],
    uncovered_conditions: ["other navigation paths"],
  };
}

export function manifestFixture() {
  return {
    run_id: "run_unit",
    target: { package: "com.insecureshop", apk_sha256: apkHash, apk_path: "/tmp/InsecureShop.apk" },
    device: { serial: "device" },
  };
}

export function resultFixture(probe, hits = [], overrides = {}) {
  const installations = probe.hook_targets.map((hook, index) => ({
    template_id: hook.template_id,
    method: hook.method,
    required: hook.required,
    status: "installed",
    script_id: `script_${index}`,
    hook_id: `hook_${index}`,
  }));
  return {
    probe_id: probe.probe_id,
    run_id: probe.run_id,
    started_at: "2026-12-29T00:00:00.000Z",
    finished_at: "2026-12-29T00:00:10.000Z",
    session_id: "session_unit",
    frida_session_id: "frida_unit",
    frida_pid: 123,
    device_id: "device",
    pid_before: [{ pid: 123, boot_id: "boot", start_ticks: 1, cmdline: "com.insecureshop" }],
    pid_after: [{ pid: 123, boot_id: "boot", start_ticks: 1, cmdline: "com.insecureshop" }],
    hook_status: "installed",
    hook_installations: installations,
    hook_hits: hits,
    trigger_status: "success",
    process_changed: false,
    artifact_path: `runtime/probes/${probe.probe_id}.json`,
    limitations: [],
    status: hits.some((hit) => hit.type === "hook_invocation") ? "REACHED" : "NOT_REACHED",
    ...overrides,
  };
}

export function invocationFixture(probe, args, index = 0) {
  return {
    script_id: `script_${index}`,
    index: 1,
    timestamp: Date.parse("2026-12-29T00:00:05.000Z"),
    type: "hook_invocation",
    payload: { method: probe.hook_targets[index].method, args, threadId: 123, invocation_context: { root_invocation_id: "invoke-1", invocation_id: `invoke-1-sink-${index}`, root_method_signature: "com.insecureshop.WebViewActivity.onCreate" }, backtrace: ["at com.insecureshop.WebViewActivity.onCreate(WebViewActivity.kt:45)"] },
  };
}

export function sourceInvocationFixture(probe, canary = probe.canary_url, index = 1) {
  return {
    script_id: `script_${index}`,
    index: 0,
    timestamp: Date.parse("2026-12-29T00:00:04.000Z"),
    type: "hook_invocation",
    payload: { method: probe.hook_targets[index].method, args: ["url"], retval: canary, threadId: 123, invocation_context: { root_invocation_id: "invoke-1", invocation_id: `invoke-1-source-${index}`, root_method_signature: "com.insecureshop.WebViewActivity.onCreate" }, backtrace: ["at com.insecureshop.WebViewActivity.onCreate(WebViewActivity.kt:45)"] },
  };
}
