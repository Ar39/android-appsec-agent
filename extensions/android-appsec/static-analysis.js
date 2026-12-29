const API_TARGETS = [
  { key: "loadUrl", className: "android.webkit.WebView", method: "loadUrl" },
  { key: "addJavascriptInterface", className: "android.webkit.WebView", method: "addJavascriptInterface" },
  { key: "setJavaScriptEnabled", className: "android.webkit.WebSettings", method: "setJavaScriptEnabled" },
  { key: "setAllowFileAccess", className: "android.webkit.WebSettings", method: "setAllowFileAccess" },
  { key: "setAllowFileAccessFromFileURLs", className: "android.webkit.WebSettings", method: "setAllowFileAccessFromFileURLs" },
  { key: "setAllowUniversalAccessFromFileURLs", className: "android.webkit.WebSettings", method: "setAllowUniversalAccessFromFileURLs" },
  { key: "setMixedContentMode", className: "android.webkit.WebSettings", method: "setMixedContentMode" },
  { key: "sslProceed", className: "android.webkit.SslErrorHandler", method: "proceed" },
];

const dotted = (name) => name?.replace(/^L/, "").replace(/;$/, "").replaceAll("/", ".");
const textOf = (raw) => raw?.content?.map((item) => item.text || "").join("\n") || "";

export async function runStaticAnalysis(bridge, store, analysisId) {
  const manifest = await bridge.call("asc", "apk_get_manifest", {
    analysis_id: analysisId, include_xml: true,
  }, "static/asc/raw/manifest.json", { timeoutMs: 90_000 });
  store.writeJson("static/asc/manifest_analysis.json", { ...manifest.data, raw_artifact_path: manifest.artifact_path }, "asc-mcp");
  const classes = await bridge.call("asc", "apk_list_classes", {
    analysis_id: analysisId, query: "webview", limit: 500,
  }, "static/asc/raw/webview_classes.json");
  store.writeJson("static/asc/webview_classes.json", { classes: (classes.data.classes || []).map(dotted), total: classes.data.total || 0, raw_artifact_path: classes.artifact_path }, "asc-mcp");

  const references = {};
  const methods = [];
  for (const target of API_TARGETS) {
    const result = await bridge.call("asc", "apk_find_method_references", {
      analysis_id: analysisId,
      class_name: target.className,
      method_name: target.method,
      limit: 500,
    }, `static/asc/raw/references_${target.key}.json`);
    references[target.key] = result.data;
    for (const hit of result.data.hits || []) {
      methods.push({
        method_id: `sm_${String(methods.length + 1).padStart(3, "0")}`,
        api: `${target.className}.${target.method}`,
        reference_key: target.key,
        class_name: dotted(hit.method_class),
        method_name: hit.method_name,
        descriptor: hit.method_descriptor,
        matches: hit.matches,
        evidence: hit.evidence,
        artifact_path: result.artifact_path,
      });
    }
  }

  const classNames = new Set(methods.map((method) => method.class_name));
  for (const className of (classes.data.classes || []).map(dotted)) {
    if (/Activity$|WebViewClient$/.test(className)) classNames.add(className);
  }
  const sources = {};
  const sourceArtifacts = {};
  for (const className of [...classNames].sort()) {
    const safeName = className.replaceAll(".", "_");
    const result = await bridge.call("asc", "apk_get_class_source", {
      analysis_id: analysisId, class_name: className,
    }, `static/asc/raw/source_${safeName}.json`, { timeoutMs: 90_000, allowError: true });
    if (!result.is_error && result.data.source) {
      sources[className] = result.data.source;
      sourceArtifacts[className] = result.artifact_path;
    } else {
      sourceArtifacts[className] = {
        status: "UNAVAILABLE",
        artifact_path: result.artifact_path,
        error: result.error || textOf(result.raw),
      };
    }
  }

  for (const method of methods) {
    method.source_artifact = sourceArtifacts[method.class_name];
  }
  store.writeJson("static/asc/webview_methods.json", {
    analysis_id: analysisId,
    methods,
    direct_reference_totals: Object.fromEntries(
      Object.entries(references).map(([key, value]) => [key, value.total || 0]),
    ),
    note: "Direct DEX references only; empty results do not exclude reflection or dynamic loading.",
  }, "asc-mcp");

  const callGraphEntries = [];
  const loadMethods = methods.filter((method) => method.reference_key === "loadUrl").slice(0, 6);
  for (const method of loadMethods) {
    const disassembly = await bridge.call("asc", "apk_disassemble_method", {
      analysis_id: analysisId,
      class_name: method.class_name,
      method_name: method.method_name,
      descriptor: method.descriptor,
    }, `static/asc/raw/disassemble_${method.method_id}.json`, { allowError: true });
    method.disassembly_artifact = disassembly.artifact_path;
    if (disassembly.is_error) {
      method.disassembly_error = disassembly.error || textOf(disassembly.raw);
    }
  }
  // Persist the added disassembly references without embedding instructions.
  store.writeJson("static/asc/webview_methods.json", {
    analysis_id: analysisId,
    methods,
    direct_reference_totals: Object.fromEntries(
      Object.entries(references).map(([key, value]) => [key, value.total || 0]),
    ),
    note: "Direct DEX references only; empty results do not exclude reflection or dynamic loading.",
  }, "asc-mcp");
  for (const method of loadMethods) {
    const result = await bridge.call("asc", "apk_get_call_graph", {
      analysis_id: analysisId,
      class_name: method.class_name,
      method_name: method.method_name,
      descriptor: method.descriptor,
      depth: 2,
    }, `static/asc/raw/call_graph_${method.method_id}.json`, { allowError: true });
    callGraphEntries.push({
      method_id: method.method_id,
      class_name: method.class_name,
      method_name: method.method_name,
      descriptor: method.descriptor,
      status: result.is_error ? "UNAVAILABLE" : "AVAILABLE",
      data: result.is_error ? undefined : result.data,
      error: result.is_error ? result.error || textOf(result.raw) : undefined,
      artifact_path: result.artifact_path,
    });
  }
  store.writeJson("static/asc/call_graph.json", {
    analysis_id: analysisId,
    entries: callGraphEntries,
    limitations: callGraphEntries.some((entry) => entry.status === "UNAVAILABLE")
      ? ["ASC call graph failed for at least one method; direct references and source context are not a complete call graph."]
      : [],
  }, "asc-mcp");

  const observations = [];
  for (const method of methods) {
    if (method.reference_key === "loadUrl") {
      const source = sources[method.class_name] || "";
      observations.push({
        observation_id: `obs_url_${method.method_id}`,
        type: "webview_url_load",
        status: "CANDIDATE",
        method_id: method.method_id,
        affected_component: method.class_name,
        untrusted_intent_source: /getQueryParameter|getStringExtra|getDataString|getString\("url"\)/.test(source),
        source_sets_custom_client: /new\s+[\w.]*CustomWebViewClient|setWebViewClient/.test(source),
        summary: "WebView.loadUrl call site requires source and runtime validation.",
      });
    }
    if (["setAllowUniversalAccessFromFileURLs", "setAllowFileAccessFromFileURLs", "setMixedContentMode", "setJavaScriptEnabled"].includes(method.reference_key)) {
      const source = sources[method.class_name] || "";
      observations.push({
        observation_id: `obs_config_${method.method_id}`,
        type: "webview_configuration",
        status: "CANDIDATE",
        method_id: method.method_id,
        affected_component: method.class_name,
        enabled_literal_seen: source.includes(`${method.api.split(".").pop()}(1)`),
        summary: `${method.api} exists; presence alone is not a confirmed vulnerability.`,
      });
    }
    if (method.reference_key === "sslProceed") {
      const source = sources[method.class_name] || "";
      observations.push({
        observation_id: `obs_ssl_${method.method_id}`,
        type: "webview_ssl_error",
        status: source.includes("onReceivedSslError") && !source.includes(".cancel()") ? "UNSAFE_STATIC_HANDLER" : "CANDIDATE",
        method_id: method.method_id,
        affected_component: method.class_name,
        summary: "SslErrorHandler.proceed call requires onReceivedSslError context and reachability review.",
      });
    }
  }
  store.writeJson("static/asc/static_findings.json", {
    analysis_id: analysisId,
    observations,
    source_artifacts: sourceArtifacts,
    limitations: [
      "Candidates are not final findings; runtime reachability and evidence validation occur in S3/S4.",
      "No direct addJavascriptInterface reference is not proof that all bridges are absent.",
    ],
  }, "pi-planner");

  return {
    manifest: manifest.data,
    classes: (classes.data.classes || []).map(dotted),
    methods,
    sources,
    sourceArtifacts,
    observations,
    references,
    callGraphEntries,
  };
}
