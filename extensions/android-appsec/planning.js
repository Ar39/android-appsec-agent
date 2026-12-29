function activityXml(manifest, className) {
  const xml = manifest.xml || "";
  const escaped = className.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = xml.match(new RegExp(`<activity\\b[^>]*android:name="${escaped}"[^>]*>([\\s\\S]*?)</activity>`));
  return match?.[0] || "";
}

function componentFor(manifest, className) {
  return (manifest.components || []).find((component) =>
    component.kind === "activity" && (component.name === className || component.name === className.replace(/^\./, "")),
  );
}

function canary(runId, probeId, host = "example.com") {
  return `https://${host}/android-appsec-canary?run_id=${encodeURIComponent(runId)}&probe_id=${probeId}`;
}

function hooksFor(staticResult, className, sslProbe = false) {
  if (sslProbe) {
    const proceed = staticResult.methods.find((method) => method.reference_key === "sslProceed");
    return [
      { template_id: "webview_ssl_callback", method: `${proceed.class_name}.onReceivedSslError`, required: false, log_args: true, log_retval: false, log_backtrace: true },
      { template_id: "webview_ssl_proceed", method: "android.webkit.SslErrorHandler.proceed()", required: false, log_args: true, log_retval: false, log_backtrace: true },
    ];
  }
  const hooks = [{
    template_id: "webview_load_url",
    method: "android.webkit.WebView.loadUrl(java.lang.String)",
    required: true,
    log_args: true,
    log_retval: false,
    log_backtrace: true,
  }];
  const classMethods = staticResult.methods.filter((method) => method.class_name === className);
  for (const [key, method] of [
    ["setJavaScriptEnabled", "android.webkit.WebSettings.setJavaScriptEnabled(boolean)"],
    ["setAllowUniversalAccessFromFileURLs", "android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs(boolean)"],
    ["setAllowFileAccessFromFileURLs", "android.webkit.WebSettings.setAllowFileAccessFromFileURLs(boolean)"],
    ["setAllowFileAccess", "android.webkit.WebSettings.setAllowFileAccess(boolean)"],
    ["setMixedContentMode", "android.webkit.WebSettings.setMixedContentMode(int)"],
  ]) {
    if (classMethods.some((item) => item.reference_key === key)) {
      hooks.push({ template_id: `webview_${key}`, method, required: false, log_args: true, log_retval: false, log_backtrace: false });
    }
  }
  const source = staticResult.sources[className] || "";
  if (source.includes("setWebViewClient")) {
    hooks.push({ template_id: "webview_client", method: "android.webkit.WebView.setWebViewClient(android.webkit.WebViewClient)", required: false, log_args: true, log_retval: false, log_backtrace: false });
  }
  return hooks;
}

export function buildProbePlan(runId, staticResult) {
  const probes = [];
  const skipped = [];
  const loadObservations = staticResult.observations.filter((item) => item.type === "webview_url_load");
  for (const observation of loadObservations) {
    const className = observation.affected_component;
    const component = componentFor(staticResult.manifest, className);
    if (!component) {
      skipped.push({ class_name: className, reason: "Class is not a manifest activity; no V1 trigger generated." });
      continue;
    }
    const externallyReachable = component.exported === true || (component.intent_actions || []).length > 0;
    if (!externallyReachable) {
      skipped.push({ class_name: className, reason: "Activity is not exported and has no intent filter; no external V1 trigger generated." });
      continue;
    }
    const probeId = `probe_${String(probes.length + 1).padStart(3, "0")}`;
    const xml = activityXml(staticResult.manifest, className);
    const scheme = xml.match(/android:scheme="([^"]+)"/)?.[1];
    const host = xml.match(/android:host="([^"]+)"/)?.[1];
    const source = staticResult.sources[className] || "";
    let trigger;
    if ((component.intent_actions || []).includes("android.intent.action.VIEW") && scheme && source.includes("getData")) {
      const path = source.includes('"/web"') ? "/web" : "/webview";
      const nestedUrl = canary(runId, probeId);
      trigger = {
        type: "deeplink",
        value: `${scheme}://${host || ""}${path}?url=${encodeURIComponent(nestedUrl)}`,
        activity: className,
        allowed_schemes: [scheme],
      };
    } else {
      const action = (component.intent_actions || []).find((item) => item !== "android.intent.action.MAIN");
      if (action && observation.untrusted_intent_source) {
        trigger = {
          type: "intent",
          activity: className,
          action,
          allowed_actions: [action],
          string_extras: { url: canary(runId, probeId) },
        };
      } else {
        trigger = { type: "activity", activity: className };
      }
    }
    const targetMethod = staticResult.methods.find((method) => method.method_id === observation.method_id);
    probes.push({
      probe_id: probeId,
      category: "webview",
      vulnerability_type: "untrusted_webview_url",
      target_class: className,
      target_method: `${targetMethod.method_name}${targetMethod.descriptor}`,
      hook_targets: hooksFor(staticResult, className),
      trigger,
      expected_observation: ["WebView.loadUrl URL argument", "WebView settings arguments", "Java call stack"],
      success_criteria: ["Required loadUrl hook installed", "Business trigger completed", "Runtime loadUrl URL captured"],
      failure_policy: "No hit is NOT_REACHED or INCONCLUSIVE, never NOT_VULNERABLE. Tool/device failures are BLOCKED.",
      static_evidence_refs: [observation.method_id, observation.observation_id],
      canary_url: trigger.string_extras?.url || (() => {
        try { return new URL(trigger.value).searchParams.get("url"); } catch { return null; }
      })(),
    });
  }

  const sslObservation = staticResult.observations.find((item) => item.type === "webview_ssl_error" && item.status === "UNSAFE_STATIC_HANDLER");
  const baseProbe = probes.find((probe) => probe.trigger.type === "deeplink");
  if (sslObservation && baseProbe) {
    const probeId = `probe_${String(probes.length + 1).padStart(3, "0")}`;
    const badUrl = canary(runId, probeId, "self-signed.badssl.com");
    const original = new URL(baseProbe.trigger.value);
    original.searchParams.set("url", badUrl);
    probes.push({
      probe_id: probeId,
      category: "webview",
      vulnerability_type: "webview_ssl_error_bypass",
      target_class: sslObservation.affected_component,
      target_method: "onReceivedSslError",
      hook_targets: hooksFor(staticResult, sslObservation.affected_component, true),
      trigger: { ...baseProbe.trigger, value: original.toString() },
      expected_observation: ["onReceivedSslError invocation", "SslErrorHandler.proceed invocation", "SSL error details"],
      success_criteria: ["SSL callback reached", "proceed observed at runtime"],
      failure_policy: "Static unsafe handler may remain VULNERABLE; absent runtime callback is NOT_REACHED dynamic coverage, never a safety proof.",
      static_evidence_refs: [sslObservation.method_id, sslObservation.observation_id],
      canary_url: badUrl,
    });
  }

  const attackSurface = {
    run_id: runId,
    components: loadObservations.map((observation) => ({
      class_name: observation.affected_component,
      method_id: observation.method_id,
      untrusted_intent_source: observation.untrusted_intent_source,
      manifest_component: componentFor(staticResult.manifest, observation.affected_component) || null,
    })),
    skipped,
    limitations: [
      "Only explicit Activity, manifest-derived DeepLink, and restricted Intent triggers are in V1.",
      "Non-exported/internal paths without a V1 trigger are listed as skipped, not declared safe.",
    ],
  };
  return { attackSurface, probes };
}

export { activityXml, componentFor, canary };
