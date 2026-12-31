# WebView Benchmark V1 — Independent Ground Truth Audit

## 2026-12-31 深度证据复核

### 复核结论

六份正式 Ground Truth 均保持不变。本轮没有发现需要修改正式状态的新证据，结论仍为：WT-001 窄范围 `NOT_VULNERABLE`；WT-002/003 `VULNERABLE`；WT-004/005/006 `INCONCLUSIVE`。

| Case | 实现/危险行为 | 输入控制 | 实际触发 | 安全影响 | 审计建议 |
|---|---|---|---|---|---|
| WT-001 | 全 DEX 未见直接/注解/已知等效桥接 API；范围有限 | 未建立桥输入 | 动态未执行 | 未建立桥影响 | 仅限打包 DEX 直接注册范围保留 NOT_VULNERABLE |
| WT-002 | `/web → loadUrl` 完整 | 外部 deep-link URL 已确认 | 既有 canary 到达 Source/Sink | 任意导航有运行佐证，关联有限 | 保留 VULNERABLE；不要求虚构 root invocation ID |
| WT-003 | 非空 handler proceed、无 cancel | 无效证书输入为攻击面 | SSL 回调 NOT_REACHED | 静态 TLS 边界绕过链完整 | 保留 VULNERABLE，动态单独为 NOT_REACHED |
| WT-004 | JS/universal file URL 配置存在 | 文件内容控制未证实 | 敏感读取/外传未到达 | 未验证 | 保留 INCONCLUSIVE |
| WT-005 | JS enabled/loadUrl 存在 | data URI 等待验证 | 普通 URL load 有证据，脚本未到达 | 任意脚本影响未验证 | 保留 INCONCLUSIVE |
| WT-006 | extra_intent 转发与无目标限制存在 | 外部 Parcelable 静态支持 | 仅外部入口曾到达；嵌套目标未执行 | PrivateActivity 启动未验证 | 保留 INCONCLUSIVE |

### WT-006 最小外部 Intent 测试 — 完整本轮结果

**测试状态：`BLOCKED_NO_DEVICE`。证据等级：静态 Source→Sink 已确认；运行仅外部入口到达；目标组件和安全影响未验证。**

实际执行的设备前置检查：

```text
$ adb devices -l
List of devices attached

[exit_code=0]
```

| 要求步骤 | 本轮真实结果 |
|---|---|
| 外部程序/adb 构造 WebView2Activity 外层 Intent | **NOT_EXECUTED**：无在线设备，且普通 string extra 不足以构造嵌套 Parcelable |
| `extra_intent` 指向 PrivateActivity | **NOT_EXECUTED**；未修改目标 APK、exported 或测试参数 |
| 观察真正进入 PrivateActivity | **NOT_REACHED**；没有新 Activity/Hook/进程工件 |
| 保存完整命令、返回值、Logcat | 设备命令和返回值如上；**Logcat=NOT_COLLECTED_NO_DEVICE**，没有伪造日志 |
| 无 `extra_intent` 对照 | **NOT_EXECUTED**；只有历史普通 string-extra 入口证据，不冒充本轮对照 |
| 正常业务调用对照 | **NOT_EXECUTED** |
| 直接启动 PrivateActivity 负向控制 | **NOT_EXECUTED** |

历史证据仍只支持：WebView2Activity 外部入口曾成功触发，以及固定 DEX 中 `extra_intent` 的非空判断后直接 `startActivity`。它们不能证明 Android 13 上外部显式嵌套 Intent 已实际启动 `exported=false` 的 PrivateActivity。

**最终建议：保持 WT-006=`INCONCLUSIVE`、动态=`NOT_REACHED`；本轮阻塞原因是无设备。不得把 `BLOCKED_NO_DEVICE` 写成漏洞不存在，也不得写成漏洞已确认。** 后续测试必须同时保存不同 UID 正向启动、直接启动负向拒绝、无 extra/正常业务对照及目标 Activity/URL canary 证据。

### 本轮新增审计材料

- 19 项五层证据：`benchmark/known-vulnerabilities/inventory.yaml#evidence_trace`
- 快速矩阵：`benchmark/known-vulnerabilities/evidence-matrix.md`
- 候选优先级：`benchmark/known-vulnerabilities/next-benchmark-candidates.md`
- 真实命令日志：`benchmark/known-vulnerabilities/evidence/verification-log-20261231.txt`
- 工件哈希：`benchmark/known-vulnerabilities/evidence/evidence-sha256.txt`

---

初次审计日期：2026-12-30。

## 范围与证据基线

本报告只提出审计结论，**没有修改** `ground-truth/WT-001.yaml` 至 `WT-006.yaml`、`benchmark.yaml` 或正式 Benchmark 状态。

- 固定 APK：`InsecureShop.apk`
- 实测 SHA256：`a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- Package / targetSdk：`com.insecureshop` / 29
- 新反编译：Apktool 3.0.3，单一 `classes.dex` 对应的 4,848 个 smali 文件
- 持久化代码：`benchmark/known-vulnerabilities/evidence/`
- 全 DEX 检索：`benchmark/known-vulnerabilities/evidence/static-search-summary.json`
- 既有运行：`runs/run_20261230T070429Z_62c48e85/`；它是 **REAL_DEVICE_EXECUTOR_FIXTURE_NOT_LLM**，不是 Pi 自然语言 E2E
- 本轮设备：`adb devices -l` 无在线设备，未新增动态 Probe

审计只使用目标哈希一致的 ASC、Session/Trigger、Frida 工件及本轮固定 APK 代码。后续 run 的 Finding 文本不被单独采信；对全部历史 `runs/*/runtime/` 的文件扫描未发现 `PrivateActivity` 或 `extra_intent` 运行工件。

## 总结与修改建议

| Case | 当前 Ground Truth | 审计后结论 | 建议修改正式状态 |
|---|---|---|---|
| WT-001 | NOT_VULNERABLE | **在“打包 DEX 中的直接桥接注册”窄范围内成立**；不是整个 APK 的绝对安全声明 | **否**；保留现有 negative_conditions，建议后续补入全 DEX 检索证据 |
| WT-002 | VULNERABLE | **准确**；静态链路完整，运行 URL 值相互印证，调用关联限制保留正确 | **否** |
| WT-003 | VULNERABLE | **准确**；非空 handler 路径调用 proceed，注册链完整，无 cancel | **否** |
| WT-004 | INCONCLUSIVE | **准确**；危险配置不等于文件读取或泄露，修改版 POC 不适用 | **否** |
| WT-005 | INCONCLUSIVE | **准确**；JS enabled 和 URL load 不等于攻击者脚本执行 | **否**；可将 data URI 作为新候选而非升级本项 |
| WT-006 | INCONCLUSIVE | **准确且应保持**；外部入口和本地转发已证实，但 PrivateActivity 实启未证实 | **否**；不同意仅凭静态转发升级为 VULNERABLE |

## WT-001 — JavaScript Bridge exposure

### 当前 Ground Truth

`expected_status=NOT_VULNERABLE`，依据是应用类中没有直接 `addJavascriptInterface`，动态为 `NOT_REACHED`。原文件已明确限定为单 DEX 直接调用，并声明反射、动态加载、native/IPC 未完全覆盖。

### 审计后结论

**窄范围结论有支持，不能扩大解释为整个 APK 无 JavaScript Bridge 风险。**

本轮额外完成全 DEX 文本检索：4,848 个 smali 文件中，`addJavascriptInterface`、`JavascriptInterface`、`removeJavascriptInterface`、`evaluateJavascript`、`loadDataWithBaseURL`、`postWebMessage`、`addWebMessageListener` 均为零命中。APK 没有打包 native library。应用命名空间的反射/ClassLoader 检索只命中 `LoginActivity` 的第三方 `MainInterface.getInstance` 路径，没有命中桥接注册。

因此，没有发现直接、注解、已知反射或等效 WebMessage 桥接机制；但文本检索仍不能排除运行时下载代码、原生/IPC 或混淆构造调用。

### 支持证据

- `benchmark/known-vulnerabilities/evidence/static-search-summary.json#bridge_and_script_api_search`
- 同文件 `application_reflection_dynamic_loading_search`、`native_libraries`
- `evidence/smali/com/insecureshop/WebViewActivity.smali#onCreate`
- `evidence/smali/com/insecureshop/WebView2Activity.smali#onCreate`
- `evidence/smali/com/insecureshop/PrivateActivity.smali#onCreate`
- `runs/run_20261230T070429Z_62c48e85/static/asc/raw/references_addJavascriptInterface.json`

### 反向证据与限制

- 没有运行动态加载或 native/IPC 全覆盖；动态状态仍为 `NOT_REACHED`。
- 零直接字符串引用本身不是全局安全证明；本结论依赖既有 Ground Truth 的窄范围限定。

### 公开资料对应

官方 19 项没有独立的 JavaScript Bridge 类别。KVI-017 的 JavaScript/file 配置不能作为桥接存在证据。

### 是否建议修改

**不建议修改状态。** 若未来把类别解释成“所有可能的桥接风险”，则应改为 `INCONCLUSIVE`，而不是沿用当前窄范围 `NOT_VULNERABLE`。建议仅补充本轮全 DEX 检索引用，继续保留动态和动态加载限制。

## WT-002 — Deep Link URL injection

### 当前 Ground Truth

`VULNERABLE`；`WebViewActivity` 的 `/web` 外部 deep link 将 `url` 查询参数送入 `loadUrl`，没有有效 scheme/host allowlist。动态为相同 canary 的 Source/Sink 证据，但缺少 root invocation association。

### 审计后结论

**结论准确。** Manifest 的 VIEW/BROWSABLE 自定义 scheme intent filter 在 targetSdk 29 下使 Activity 对外可达。`/web` 分支仅解析 path 和 query，未检查目标 URL scheme 或 host。`/webview` 的独立 suffix 检查不保护 `/web`。

运行工件中 `Uri.getQueryParameter("url")` 与 `WebView.loadUrl` 包含同一唯一 canary，PID/thread 相同，应用栈分别为 `WebViewActivity.kt:35` 和 `:45`。这是 URL 数据流证据，不额外声称 JavaScript、文件或 native 影响。

### 支持证据

- `evidence/AndroidManifest.xml#WebViewActivity`
- `evidence/smali/com/insecureshop/WebViewActivity.smali#onCreate`
- `runs/run_20261230T070429Z_62c48e85/runtime/probes/probe_001_attempt_0.json`
- `runs/run_20261230T070429Z_62c48e85/runtime/probes/probe_001_attempt_0_trigger.json`
- `runs/run_20261230T070429Z_62c48e85/evidence/executor_validation.json#probes[0].source_sink_correlation`
- 主报告：`runs/run_20261230T070429Z_62c48e85/report/report.md`

### 反向证据与限制

- 当前 Frida 工件没有 `root_invocation_id`；不能声称完整 root-call 关联。
- 本轮复核不要求补造不存在的 root invocation ID；既有完整值、PID/thread 和应用栈支持当前“有限关联”表述，不支持提升为更强调用证明。
- 本项不证明 bridge、renderer compromise 或文件泄露。

### 公开资料对应

KVI-002。KVI-003 的 `/webview` 完整字符串 suffix 校验是另一条路径，不应合并为同一 Ground Truth。

### 是否建议修改

**不建议。** 当前限制描述与真实工件一致。

## WT-003 — SSL error handling

### 当前 Ground Truth

`VULNERABLE`；`CustomWebViewClient.onReceivedSslError` 在非空 handler 路径调用 `proceed()`，动态 SSL 回调 `NOT_REACHED`。

### 审计后结论

**结论准确。** smali 的控制流只有 `if-eqz handler`：非空时直接 `proceed()`，随后 return；没有 `cancel()` 或证书拒绝逻辑。`WebViewActivity` 构造并注册这一 client，形成完整静态链。

### 支持证据

- `evidence/smali/com/insecureshop/util/CustomWebViewClient.smali#onReceivedSslError`
- `evidence/smali/com/insecureshop/WebViewActivity.smali#onCreate`
- `runs/run_20261230T070429Z_62c48e85/static/asc/raw/disassemble_sm_064.json`
- `runs/run_20261230T070429Z_62c48e85/static/asc/raw/disassemble_sm_057.json`

### 反向证据与限制

- handler 为 null 时不调用 `proceed()`；结论只覆盖有效的非空 handler。
- 未执行真实 MITM/无效证书回调，不能把动态 `NOT_REACHED` 改写成动态通过。
- 没有证据表明 `WebView2Activity` 或 `PrivateActivity` 也注册了这一 client。

### 公开资料对应

KVI-016；Part 1 与学术论文只作补充，固定 DEX 是决定依据。

### 是否建议修改

**不建议。** 静态证据足以支持当前窄范围结论，动态缺口已明确记录。

## WT-004 — WebView file access configuration

### 当前 Ground Truth

`INCONCLUSIVE`；三个 Activity 均启用 JavaScript 和 `setAllowUniversalAccessFromFileURLs(true)`，但真实文件读取、跨源访问和外传未证实。

### 审计后结论

**结论准确。** 配置确实存在；外部 URL 也能进入 `WebViewActivity`/`WebView2Activity`。但是还缺少攻击者可控且当前应用可读的本地文件、脚本执行、敏感文件读取及远程外传证据。

### 支持证据

- 三个 Activity 的 `onCreate` smali
- `evidence/AndroidManifest.xml#application`
- `benchmark/known-vulnerabilities/inventory.yaml#KVI-017`

### 反向证据与限制

- `PrivateActivity exported=false`，不能在没有其他入口链时当作直接外部入口。
- Part 2 明确给测试 APK 添加 `android:requestLegacyExternalStorage="true"`；当前固定 APK 没有该属性。
- Android 13 存储和文件源行为未通过当前 POC 验证。仅有配置不能判定 CONFIRMED_VULNERABLE。

### 公开资料对应

KVI-017。KVI-011 的 FileProvider 根路径是另一种授权问题，不能补齐 WebView 文件外传证据。

### 是否建议修改

**不建议。** 保留 `INCONCLUSIVE`；后续需要独立的受控文件读取与外传 Probe。

## WT-005 — JavaScript execution and URL loading

### 当前 Ground Truth

`INCONCLUSIVE`；JavaScript enablement 和 URL loading 已确认，攻击者控制的 JavaScript 执行及危险影响未到达。

### 审计后结论

**结论准确。** 三个 Activity 的 JS 配置及 `loadUrl` 是执行环境，不等于漏洞本身。既有运行观察的是 HTTPS URL 导航，没有 DOM、脚本 canary、native bridge 或敏感能力影响。

### 支持证据

- 三个 Activity 的 `onCreate` smali
- `evidence/static-search-summary.json#bridge_and_script_api_search`
- `runs/run_20261230T070429Z_62c48e85/runtime/probes/probe_001_attempt_0.json`

### 反向证据与限制

- 全 DEX 未发现直接 `evaluateJavascript` 或 bridge API，但网页内联脚本不需要应用调用 `evaluateJavascript`；零命中不是脚本不可执行证明。
- `/web` 和 WebView2 输入没有 scheme allowlist，`data:` URI 是可审计候选；本轮没有 data payload 的真实执行工件。

### 公开资料对应

KVI-006 与 KVI-017。官方“Unprotected Data URIs”不能直接替代 WT-005 的运行脚本证明。

### 是否建议修改

**不建议修改 WT-005 状态。** 建议后续新增独立 data-URI 用例，以唯一 DOM/script canary 验证内容执行，而不是把普通 URL load 升级为脚本漏洞。

## WT-006 — Intent Redirection involving WebView entry points

### 当前 Ground Truth

`INCONCLUSIVE`；`WebView2Activity.onCreate` 的 `getParcelableExtra("extra_intent") → null check → startActivity(same object) → finish` 已静态确认，动态为 `NOT_REACHED`。

### 审计后结论

**当前状态准确，不能仅凭转发代码升级。**

已确认的事实：

1. `WebView2Activity` 有自定义 `com.insecureshop.action.WEBVIEW`、DEFAULT、BROWSABLE filter；targetSdk 29 下对外可达。
2. 既有真实 Trigger 成功打开 `WebView2Activity`，证明入口可触发；该 Trigger 只有普通 string URL extra，不携带嵌套 Parcelable Intent。
3. smali 在 167–177 行读取并 cast `extra_intent`，181–190 行对同一个 `v0` 做非空检查、直接 `startActivity(v0)`、finish、return；没有目标 package/class allowlist。
4. `PrivateActivity` 声明 `exported=false`，其 `onCreate` 读取 `url` 并调用 `loadUrl`。

尚未确认的事实：外部调用者构造的显式嵌套 Intent 是否在目标 Android 13 上实际经此路径启动 `PrivateActivity`。没有 `PrivateActivity.onCreate`、目标启动结果或嵌套 URL canary 工件。`exported=false` 既不是“重定向一定安全”的证明，也不是“重定向必然可利用”的证明。

### 支持证据

- `evidence/AndroidManifest.xml#WebView2Activity`
- `evidence/AndroidManifest.xml#PrivateActivity`
- `evidence/smali/com/insecureshop/WebView2Activity.smali#onCreate`
- `evidence/smali/com/insecureshop/PrivateActivity.smali#onCreate`
- `runs/run_20261230T070429Z_62c48e85/runtime/probes/probe_002_attempt_0_trigger.json`
- `runs/run_20261230T070429Z_62c48e85/static/asc/raw/disassemble_sm_024.json`
- `runs/run_20261230T070429Z_62c48e85/static/asc/raw/disassemble_sm_033.json`

### 反向证据与实际验证结果

- `evidence/static-search-summary.json#historical_runtime_private_activity_or_extra_intent_artifact_hits` 为 `[]`。
- 本轮 `adb devices -l` 实际输出只有 `List of devices attached`，没有设备；未执行新的外部 Intent 触发。
- `runs/run_20261230T081220Z_32e8d0c1/report/report.md` 虽包含“可启动 PrivateActivity”的 Finding 文本，但同一报告明确记录 Trigger 成功 0、Hook 安装 0、目标路径到达 0，动态为 `NOT_RUN`，**不构成验证证据**。
- 因此，本轮对“是否能通过外部 Intent 实际启动 PrivateActivity”的回答是：**未验证，不能声称已成功启动。**

### 公开资料对应

KVI-005；Part 2 Vulnerability #11 提供第三方攻击场景，但其 APK 哈希不匹配证明缺失，且文章整体声明使用 patched target。公开场景不能代替当前设备和固定 APK 的运行证据。

### 是否建议修改

**不建议修改正式状态，保持 `INCONCLUSIVE`。** 旧审计草稿中“仅凭静态链升级 VULNERABLE”的建议不采纳。

设备恢复后，应通过项目授权的 `android_webview_test`/最小外部触发能力执行一次不同 UID 的测试：

1. 负向控制：外部测试调用者直接启动 `PrivateActivity`，保存真实 SecurityException/拒绝结果。
2. 正向触发：外部调用者显式启动 `WebView2Activity`，`extra_intent` 为显式指向 `PrivateActivity` 的 Parcelable Intent，嵌套 `url` 使用唯一 canary。
3. 客观证据：保存外层 Trigger、目标进程/PID、`PrivateActivity.onCreate` 到达和 `loadUrl(canary)`；若使用 Hook，只能使用项目批准的模板。
4. 只有正向路径成功且负向控制被系统拒绝时，才把“跨非导出边界”升级为已证实；失败则记录真实错误并重新审计系统限制。

## 审计边界

- 未修改 Agent、Planner、MCP、Skill、Hook Template、Validator 或任何 WT 原始 YAML。
- 未运行 Codex 模拟 Pi 自然语言 E2E。
- 未执行任意 Frida 脚本、ADB shell、UI 自动探索或外部漏洞平台测试。
- 本报告不将公开文章中的修改版 APK、历史 AWS 状态或历史 Finding 文本转写为固定 APK Ground Truth。
