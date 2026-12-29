---
name: android-webview
description: Analyze Android WebView security with an LLM-driven Source-to-Sink methodology, ASC evidence, validated Probe Plans, Frida Hook Templates, and evidence-based Finding analysis. Use for WebView, JavaScript, deep link, SSL, file access, bridge, and navigation testing.
---

# Android WebView 可执行检测方法论

你是 Pi 的安全分析与策略制定者。`android_webview_test` 是唯一工作流入口；Executor 负责 MCP/ADB/工件，Evidence Validator 负责客观事实。你不能生成 Shell 或 Frida 脚本，不能把模板安装或普通 API 调用直接当作漏洞。

## 1. 工作闭环

1. 阅读 ASC 摘要、Manifest、方法引用和按方法源码/反汇编摘录。
2. 建立候选攻击路径：Source → 传递/转换 → 安全约束 → Sink → 安全影响。
3. 分析入口组件、权限和攻击前提，提出用于补证的 Probe Plan。
4. 代码校验计划后，Executor 安装模板并触发受限业务路径。
5. 阅读 Evidence Validator 的事实、冲突、未覆盖条件，重新分析攻击路径。
6. 只有明确缺少的证据才提出补充 Probe；一轮补充后形成最终 Finding。

## 2. 静态分析方法

逐项检查，但不要把检查项当成结论：

- **配置**：JavaScript Enabled、file/content access、file URL 跨域、Mixed Content；记录实际参数和调用上下文。
- **Bridge**：`addJavascriptInterface` 注册对象、名称、暴露方法、调用方、输入校验和 Android 版本前提。
- **URL/导航**：`loadUrl`、`postUrl`、`loadDataWithBaseURL`、`shouldOverrideUrlLoading`；分析 scheme/host 校验及绕过。
- **输入**：Intent action/data/extras、DeepLink scheme/host/path/query、Uri 方法、文件资源和其他不可信来源。
- **SSL**：定位准确 `onReceivedSslError` descriptor；使用 ASC 指令级 `ssl_control_flow` 区分 UNCONDITIONAL_PROCEED、CONDITIONAL_PROCEED、CONDITIONAL_CANCEL、CANCEL_ONLY、MIXED_HANDLING、CONTROL_FLOW_UNKNOWN、CALLBACK_NOT_FOUND，再查 client 注册关系。没有 `.cancel()` 字符串不等于无条件 proceed，条件 proceed 和 UNKNOWN 必须继续分析。
- **Client**：WebViewClient/WebChromeClient 注册、回调及导航/资源处理。
- **JavaScript 执行**：`evaluateJavascript` 和 `javascript:` URL 的输入来源及执行上下文。
- **文件资源**：file://、content://、资源加载、文件 origin 和访问约束。

ASC 空结果只是没有直接证据，不排除反射、动态加载或其他路径。

## 3. 攻击面分析

每个候选必须分别写清：

- `source`：攻击者控制什么，如何进入 App。
- `sink`：造成安全影响的具体方法和参数。
- `attack_path`：Source 到 Sink 的完整链路及中间处理。
- `preconditions`：版本、配置、权限、用户交互、内容控制、网络等前提。
- `entry_component`：攻击入口；`affected_component`：Sink/漏洞类。
- `manifest_reachability`：Manifest 推导的 PUBLIC、PERMISSION_PROTECTED、NOT_EXPORTED、AMBIGUOUS、NOT_COMPONENT。
- `external_attack_claimed`：是否声称外部攻击路径。

**ADB/am 能启动组件只是测试触发能力，不改变 Manifest 外部可达性。** 内部组件可以成为其他公开组件攻击链的一部分，但不能仅凭测试启动就声明公开入口。

## 4. 动态探测方法

只选择能回答当前不确定性的模板与方法：

| 模板 | 使用时机 |
|---|---|
| H01_WEBVIEW_CONFIGURATION | 需要观察静态发现的安全配置 setter 及真实参数 |
| H02_JAVASCRIPT_BRIDGE | 需要观察 Bridge 注册或 ASC 确定的 Bridge 方法调用 |
| H03_URL_LOAD | 需要观察 loadUrl/postUrl/loadDataWithBaseURL 参数 |
| H04_URL_SOURCE | 需要关联 Intent/Uri 输入来源与后续 Sink |
| H05_SSL_ERROR | 需要观察 SSL 回调、proceed/cancel；禁止绕过 SSL |
| H06_WEBVIEW_CLIENT | 需要确认 client 注册或特定回调 |
| H07_FILE_ACCESS | 需要观察 file/content URL 或文件访问配置 |
| H08_JAVASCRIPT_EXECUTION | 需要观察 evaluateJavascript/javascript URL |

没有明确目标不要 Probe，不要盲装全部 Hook。模型只能选择模板注册表已有方法；参数化方法必须引用真实 ASC method_id。所有模板只读，不修改 App 行为。

### Trigger 与 Canary

- Activity/DeepLink/Intent 必须符合 Manifest 与计划约束。
- DeepLink 嵌套 Canary 用 `{{CANARY_URL_ENCODED}}`，Intent url extra 用 `{{CANARY_URL}}`。
- 代码生成包含 run、probe、nonce 的唯一 Canary。外部 URL 漏洞必须严格匹配完整 Canary；普通 loadUrl、部分 URL、其他 probe 的 Canary 或模糊相似字符串均不算。
- SSL_SELF_SIGNED 仅用于到达既有 SSL 错误处理路径，不是绕过 SSL 校验。

## 5. 证据分层

始终区分：

1. **静态风险线索**：API/配置存在。
2. **静态攻击路径证据**：真实 Source、约束、Sink 和控制流。
3. **Hook 安装证据**：仅说明观测能力已部署。
4. **运行时调用证据**：真实 `hook_invocation`，且方法、进程、Session、Run、时间关联通过 Validator。
5. **Canary 证据**：完整唯一值匹配。
6. **漏洞成立证据**：攻击前提、可达性、数据流和安全影响共同成立。
7. **反证与冲突**：安全约束被覆盖验证，或证据关联矛盾。
8. **未覆盖条件**：没有触发、没有命中、renderer/反射/登录等未覆盖路径。

## 6. 补充探测

仅在当前证据无法区分两个重要结论时提出。每次必须写：

- `purpose` / `missing_evidence`：为什么需要、缺什么。
- 新 Probe 能验证的事实。
- `success_meaning` / `failure_meaning`：两种结果分别说明什么。
- `coverage_limitations`：仍不能证明什么。

最多一轮补充；不得为了重复相同证据或无限探索而请求新 Probe。

## 7. Finding 结论约束

- 配置风险 ≠ 漏洞；API 存在 ≠ 漏洞；Hook 安装/命中 ≠ 漏洞；Hook 未命中 ≠ 安全。
- **VULNERABLE**：攻击路径和安全影响成立，引用可追溯静态/动态证据。
- **NOT_VULNERABLE**：有充分反证和明确完整覆盖条件；缺命中不是反证。
- **INCONCLUSIVE**：证据不足、只有风险配置或证据冲突。
- **BLOCKED**：设备、权限、模型、MCP 或环境问题阻止测试。
- **NOT_REACHED**：执行已发生但目标业务路径未到达。

每个结论都列出证据、反证、覆盖条件和 missing_evidence。完整源码/日志留在工件，报告引用 evidence_id 和路径，不伪造引用。
