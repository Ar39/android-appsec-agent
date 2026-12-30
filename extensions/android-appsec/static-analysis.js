import { analyzeIntentRedirections } from "./intent-redirection.js";
import { analyzeClientRegistrations } from "./webview-client.js";
import { mcpResultText } from "./mcp.js";
import { classifySslControlFlow } from "./ssl-control-flow.js";
const API_TARGETS = [
  { key: "loadUrl", className: "android.webkit.WebView", method: "loadUrl" },
  { key: "postUrl", className: "android.webkit.WebView", method: "postUrl" },
  { key: "loadDataWithBaseURL", className: "android.webkit.WebView", method: "loadDataWithBaseURL" },
  { key: "evaluateJavascript", className: "android.webkit.WebView", method: "evaluateJavascript" },
  { key: "intentGetData", className: "android.content.Intent", method: "getData" },
  { key: "intentGetDataString", className: "android.content.Intent", method: "getDataString" },
  { key: "intentGetStringExtra", className: "android.content.Intent", method: "getStringExtra" },
  { key: "intentGetParcelableExtra", className: "android.content.Intent", method: "getParcelableExtra" },
  { key: "startActivity", className: "Activity", method: "startActivity", fuzzy_class: true },
  { key: "bundleGetString", className: "android.os.Bundle", method: "getString" },
  { key: "uriGetQueryParameter", className: "android.net.Uri", method: "getQueryParameter" },
  { key: "addJavascriptInterface", className: "android.webkit.WebView", method: "addJavascriptInterface" },
  { key: "setWebViewClient", className: "android.webkit.WebView", method: "setWebViewClient" },
  { key: "setWebChromeClient", className: "android.webkit.WebView", method: "setWebChromeClient" },
  { key: "shouldOverrideUrlLoading", className: "android.webkit.WebViewClient", method: "shouldOverrideUrlLoading" },
  { key: "setJavaScriptEnabled", className: "android.webkit.WebSettings", method: "setJavaScriptEnabled" },
  { key: "setAllowFileAccess", className: "android.webkit.WebSettings", method: "setAllowFileAccess" },
  { key: "setAllowContentAccess", className: "android.webkit.WebSettings", method: "setAllowContentAccess" },
  { key: "setAllowFileAccessFromFileURLs", className: "android.webkit.WebSettings", method: "setAllowFileAccessFromFileURLs" },
  { key: "setAllowUniversalAccessFromFileURLs", className: "android.webkit.WebSettings", method: "setAllowUniversalAccessFromFileURLs" },
  { key: "setMixedContentMode", className: "android.webkit.WebSettings", method: "setMixedContentMode" },
  { key: "sslProceed", className: "android.webkit.SslErrorHandler", method: "proceed" },
  { key: "sslCancel", className: "android.webkit.SslErrorHandler", method: "cancel" },
];

const dotted = (name) => name?.replace(/^L/, "").replace(/;$/, "").replaceAll("/", ".");
const textOf = (raw) => mcpResultText(raw);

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
      fuzzy_class: target.fuzzy_class || false,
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
    if (/Activity$|WebViewClient$|WebChromeClient$/.test(className)) classNames.add(className);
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

  const callbackControlFlows = [];
  const sslOwners = new Set(methods.filter((method) => ["sslProceed", "sslCancel"].includes(method.reference_key)).map((method) => method.class_name));
  for (const className of [...classNames].filter((name) => name.endsWith("WebViewClient") && !sslOwners.has(name))) {
    const descriptor = "(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V";
    const result = await bridge.call("asc", "apk_disassemble_method", {
      analysis_id: analysisId, class_name: className, method_name: "onReceivedSslError", descriptor,
    }, `static/asc/raw/ssl_callback_${className.replaceAll(".", "_")}.json`, { allowError: true });
    const error = result.is_error ? result.error || textOf(result.raw) : null;
    const notFound = /not found|no such method|does not exist|method.*missing/i.test(error || "");
    const analysis = result.is_error
      ? classifySslControlFlow({ callbackFound: !notFound, error })
      : classifySslControlFlow({ instructions: result.data.instructions });
    callbackControlFlows.push({ class_name: className, descriptor, artifact_path: result.artifact_path, ...analysis });
  }

  const callGraphEntries = [];
  const loadMethods = methods.filter((method) => method.reference_key === "loadUrl").slice(0, 6);
  const disassemblyMethods = methods.filter((method) =>
    ["loadUrl", "sslProceed", "sslCancel", "evaluateJavascript", "setWebViewClient"].includes(method.reference_key) ||
    (["intentGetParcelableExtra", "startActivity"].includes(method.reference_key) && method.class_name.startsWith(`${manifest.data.package_name}.`)),
  ).slice(0, 24);
  for (const method of disassemblyMethods) {
    const disassembly = await bridge.call("asc", "apk_disassemble_method", {
      analysis_id: analysisId,
      class_name: method.class_name,
      method_name: method.method_name,
      descriptor: method.descriptor,
    }, `static/asc/raw/disassemble_${method.method_id}.json`, { allowError: true });
    method.disassembly_artifact = disassembly.artifact_path;
    method.disassembly_offset_unit = "byte"; // Confirmed from ASC: if-eqz +005h at 0 targets byte offset 10.
    if (disassembly.is_error) {
      method.disassembly_error = disassembly.error || textOf(disassembly.raw);
    } else if (["intentGetParcelableExtra", "startActivity"].includes(method.reference_key)) {
      method.intent_redirections = analyzeIntentRedirections(disassembly.data.instructions);
    } else if (method.reference_key === "setWebViewClient") {
      method.client_registrations = analyzeClientRegistrations(disassembly.data.instructions);
    } else if (["sslProceed", "sslCancel"].includes(method.reference_key)) {
      method.disassembly_excerpt = JSON.stringify(disassembly.data).slice(0, 12000);
      method.ssl_control_flow = classifySslControlFlow({ instructions: disassembly.data.instructions });
    }
    if (disassembly.is_error && ["sslProceed", "sslCancel"].includes(method.reference_key)) {
      method.ssl_control_flow = classifySslControlFlow({ error: disassembly.error || textOf(disassembly.raw) });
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

  const observations = methods.map((method) => {
    const source = sources[method.class_name] || "";
    const indicators = ["getQueryParameter", "getStringExtra", "getDataString", "getData()", "onReceivedSslError", "setWebViewClient", "setWebChromeClient", "shouldOverrideUrlLoading", "evaluateJavascript", "javascript:"]
      .filter((indicator) => source.includes(indicator));
    return {
      observation_id: `obs_${method.method_id}`,
      type: "asc_api_reference",
      reference_key: method.reference_key,
      method_id: method.method_id,
      affected_component: method.class_name,
      source_indicators: indicators,
      literal_enable_call_seen: source.includes(`${method.api.split(".").pop()}(1)`),
      method_descriptor: method.descriptor,
      summary: "Neutral ASC reference and source indicators; security meaning is delegated to the LLM Planner.",
    };
  });
  for (const observation of observations.filter((item) => item.reference_key === "sslProceed")) {
    observation.cancel_references = methods.filter((method) =>
      method.reference_key === "sslCancel" && method.class_name === observation.affected_component,
    ).map((method) => method.method_id);
    observation.callback_method_verified = observation.method_descriptor === "(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V";
  }

  store.writeJson("static/asc/static_findings.json", {
    analysis_id: analysisId,
    observations,
    ssl_control_flow: [
      ...callbackControlFlows,
      ...methods.filter((method) => method.ssl_control_flow).map((method) => ({ method_id: method.method_id, class_name: method.class_name, descriptor: method.descriptor, ...method.ssl_control_flow })),
    ],
    source_artifacts: sourceArtifacts,
    limitations: [
      "These are neutral observations, not vulnerability conclusions; the LLM Planner must analyze source, constraints and reachability.",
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
    sslControlFlows: [
      ...callbackControlFlows,
      ...methods.filter((method) => method.ssl_control_flow).map((method) => ({ method_id: method.method_id, ...method.ssl_control_flow })),
    ],
  };
}
