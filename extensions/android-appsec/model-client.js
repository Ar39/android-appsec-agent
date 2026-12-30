export class ModelCallError extends Error {
  constructor(message, code = "MODEL_CALL_FAILED", details = {}) {
    super(message);
    this.code = code;
    this.details = details;
  }
}

function textOf(message) {
  return (message?.content || []).filter((part) => part.type === "text").map((part) => part.text).join("\n").trim();
}

function parseJson(text) {
  let value = text.trim();
  const fence = value.match(/^```(?:json)?\s*\n([\s\S]*?)\n```$/);
  if (fence) value = fence[1].trim();
  try { return JSON.parse(value); } catch (error) {
    throw new ModelCallError(`Model did not return a single valid JSON document: ${error.message}`, "MODEL_INVALID_JSON", { text });
  }
}

export async function requestModelJson({ ctx, store, signal, purpose, systemPrompt, input, artifactPath, maxTokens = 24000 }) {
  if (!ctx.model || !ctx.modelRegistry?.complete) {
    throw new ModelCallError("Pi has no active model/modelRegistry; LLM analysis cannot run", "MODEL_UNAVAILABLE");
  }
  const controller = new AbortController();
  const abort = () => controller.abort(signal?.reason);
  if (signal?.aborted) abort();
  signal?.addEventListener("abort", abort, { once: true });
  const timeout = setTimeout(() => controller.abort(new Error("model request timeout")), 600_000);
  const startedAt = new Date().toISOString();
  store.updateJson("manifest.json", { tools: { ...store.readJson("manifest.json").tools, model: { provider: ctx.model.provider, id: ctx.model.id, status: "calling", purpose } } });
  store.log("model_call_start", { purpose, artifact_path: artifactPath, model: ctx.model.id, provider: ctx.model.provider });
  try {
    const response = await ctx.modelRegistry.complete(ctx.model, {
      systemPrompt,
      messages: [{ role: "user", content: [{ type: "text", text: JSON.stringify(input) }], timestamp: Date.now() }],
    }, { signal: controller.signal, maxTokens, temperature: 0 });
    const record = {
      purpose,
      model: { id: ctx.model.id, provider: ctx.model.provider },
      started_at: startedAt,
      finished_at: new Date().toISOString(),
      input,
      response: {
        stop_reason: response.stopReason,
        error_message: response.errorMessage,
        content: response.content,
        usage: response.usage,
      },
    };
    store.writeJson(artifactPath, record, "pi-llm");
    store.updateJson("manifest.json", { tools: { ...store.readJson("manifest.json").tools, model: { provider: ctx.model.provider, id: ctx.model.id, status: "called", purpose } } });
    store.log("model_call_end", { purpose, artifact_path: artifactPath, stop_reason: response.stopReason });
    if (["error", "aborted"].includes(response.stopReason)) {
      throw new ModelCallError(response.errorMessage || `Model request ${response.stopReason}`, response.stopReason === "aborted" ? "MODEL_ABORTED" : "MODEL_CALL_FAILED");
    }
    if (response.stopReason === "length") {
      throw new ModelCallError("Model JSON response was truncated", "MODEL_TRUNCATED");
    }
    return parseJson(textOf(response));
  } catch (error) {
    store.updateJson("manifest.json", { tools: { ...store.readJson("manifest.json").tools, model: { provider: ctx.model.provider, id: ctx.model.id, status: "error", purpose, error: String(error) } } });
    store.log("model_call_error", { purpose, artifact_path: artifactPath, error: String(error), code: error.code });
    throw error;
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener("abort", abort);
  }
}
