---
name: android-webview
description: Test Android APK WebView security using the Pi android_webview_test workflow, ASC static evidence, Frida runtime evidence, and conservative finding validation. Use for Android WebView, JavaScript, deep link, SSL error, file access, or native bridge testing requests.
---

# Android WebView 安全检测

## 唯一工作流入口

当用户提供 APK 并希望检测 WebView 安全问题时，调用真实存在的 `android_webview_test` 工具。传入 `apk_path`；多设备时传 `device_serial`；`package_name` 可选且会与 ASC 结果校验。V1 的 `detection_type` 只能为 `webview`。

不要重新实现 MCP Client。Planner 内部通过 Pi 原生调用 `mcp__asc_mcp__*` 和 `mcp__frida_mobile_mcp__*`。不要直接调用任意 UI、ADB shell 或自定义脚本工具。

## 静态审查重点

- WebView 创建、`loadUrl`、JS 开关和 URL 来源。
- `addJavascriptInterface` 及 bridge 方法暴露、调用方和输入校验。
- file/content access、file URL 跨域、mixed content。
- `WebViewClient`/`WebChromeClient`、`shouldOverrideUrlLoading` 的 scheme/host 校验。
- `onReceivedSslError` 是否无条件 `proceed`。
- Manifest 的 exported、intent-filter、DeepLink scheme/host 与目标组件可达性。

危险 API 存在只是候选。必须结合参数来源、字面量/运行时配置、注册关系和可达路径。ASC 空结果不能排除反射或动态加载。

## 动态探测策略

只执行 `plans/probe_plan.json` 中由静态证据派生的 Activity、DeepLink 或受限 Intent。Hook 必须来自 `extensions/android-appsec/hook-templates.json`：

- `android.webkit.WebView.loadUrl(java.lang.String)`：URL 参数和 Java 调用栈。
- 静态发现的 WebSettings setter：记录真实布尔值/枚举值。
- `setWebViewClient`：确认实际注册的 client。
- 静态发现的不安全 SSL client 与 `SslErrorHandler.proceed`：只有实际证书错误到达时才算动态覆盖。

Hook 应尽量在业务触发前安装。每个 probe 独立关联 session、PID 身份、Hook 安装、触发结果、消息和证据路径。进程重启最多重试一次，不做无限重试或任意 UI 探索。

## 证据关联与状态

- **VULNERABLE**：例如静态 Intent→loadUrl 路径与真实 canary URL 的 `loadUrl` 命中互证；或无条件 SSL proceed 且 client 已注册到可达 WebView，已有充分静态证据。
- **NOT_VULNERABLE**：只有相关分支覆盖完整且有充分反证。Hook 未命中本身绝不足以判定。
- **INCONCLUSIVE**：危险配置存在但利用条件未验证，或来源、注册、覆盖等证据不完整。file URL 配置在没有 file:// 利用验证时必须保持此状态。
- **BLOCKED**：设备、Lease、权限、Frida、ASC 或环境问题阻止执行。
- **NOT_REACHED**：Hook/触发已执行但目标路径未到达。

不要把候选风险写成已确认漏洞，不要把空设备/空结果解释为不存在问题，不要声称未执行的动态测试通过。

## 读取结果

优先读取 `android_webview_test` 返回的摘要和 `runs/<run_id>/report/report.md`，需要细节时按引用读取 `findings/findings.json` 与具体 probe 工件。不要把完整反编译源码、Hook 日志或调用堆栈全部载入上下文。

最终答复分别总结：已确认漏洞、未确认问题、受阻项、未到达路径、真实设备覆盖和报告路径。
