# Hook Template 盘点与真实覆盖

规范：`template_schema_version=1`；每个模板包含 id/version/category/target/methods/parameters/capture/evidence_type/execution_mode/safety_constraints/implementation_status/device_verification。模型只能选择固定方法或允许的 ASC static_method_refs，所有模板只读。

| ID | 观测能力 | 实现状态 | 真实设备验证 |
|---|---|---|---|
| H01_WEBVIEW_CONFIGURATION | JS/file/content/MixedContent setters | IMPLEMENTED | 历史 run 验证部分 Hook 安装；未据此声称运行时配置命中 |
| H02_JAVASCRIPT_BRIDGE | addJavascriptInterface、ASC Bridge 方法 | IMPLEMENTED | UNVERIFIED |
| H03_URL_LOAD | loadUrl/postUrl/loadDataWithBaseURL | IMPLEMENTED | loadUrl invocation 已验证；其余 UNVERIFIED |
| H04_URL_SOURCE | Intent/Bundle data/string extras、Uri query | IMPLEMENTED | Uri/Bundle Source invocation 已在真实 run 验证 |
| H05_SSL_ERROR | SSL callback、proceed/cancel | IMPLEMENTED | 历史 callback invocation、proceed 安装；当前 fixture SSL 未到达 |
| H06_WEBVIEW_CLIENT | WebViewClient/WebChromeClient 注册与回调 | IMPLEMENTED | setWebViewClient invocation 已验证；其余 UNVERIFIED |
| H07_FILE_ACCESS | file/content URL 与相关 setters | IMPLEMENTED | loadUrl/部分配置安装历史验证；文件利用未验证 |
| H08_JAVASCRIPT_EXECUTION | evaluateJavascript/javascript URL | IMPLEMENTED | evaluateJavascript UNVERIFIED；loadUrl 方法本身已验证 |

当前真实 Executor fixture：`runs/run_20261229T055046Z_c7102453/`。H03 在 probe_001 完整 Canary MATCHED，probe_002 为 MISMATCHED；H05 probe_003 没有 invocation，未标记为运行时覆盖。安装成功与 invocation 在 Validator 中分开。

未列入模板固定方法或未经 static_method_refs 解析的目标会被拒绝。没有原生文件读取、任意 JS 注入、SSL bypass 或行为修改模板。

补充验证：H04 新增 `android.os.Bundle.getString` 仅用于真实来源观测，仍为只读。旧 run 曾用共同方法名建立关联；最终规则已改为要求真实 root invocation context。最新 `run_20261229T105044Z_49de1a2a` 因现有 Hook 不提供该上下文而为 INVOCATION_CONTEXT_UNAVAILABLE，不再声明 Source→Sink CONFIRMED。
