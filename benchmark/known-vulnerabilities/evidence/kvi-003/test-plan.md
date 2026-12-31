# KVI-003 / 拟议 WT-007 — 后续 Pi 动态验证方案

文档状态：**DESIGN ONLY / NOT EXECUTED**。本方案供用户后续手动运行 Pi；本轮没有运行 Pi、Frida、ADB 或真实设备测试。

## 1. 目标与判定原则

动态测试必须证明：

> 同一个外部 Deep Link 输入，经 `/webview` 的完整字符串后缀判断后，以相同的非空 URL 到达 `WebView.loadUrl`；对于 Bypass，静态 `Uri.host` 解析还必须明确不属于可信域名。

不能以以下事件代替成功：

- 其他 Activity、其他 probe 或 `/web` 分支的 URL 事件；
- 仅安装 Hook；
- 仅调用 `loadUrl(null)`；
- 仅观察到普通/历史 `loadUrl`；
- 页面能打开但没有 Source→Sink 关联；
- WT-002 的既有 canary 或 Ground Truth。

页面网络加载和渲染不是本 Case 的必要成功条件；Sink 参数及调用链才是核心。

## 2. 固定前提

- Package：`com.insecureshop`
- APK SHA256：`a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- targetSdk：29
- 入口：`com.insecureshop.WebViewActivity`
- 外层 path：必须为 `/webview`
- 外层 Deep Link：

```text
insecureshop://com.insecureshop/webview?url={{CANARY_URL_ENCODED}}
```

- 不修改 APK、Manifest、Agent、Validator、Skill 或 Hook Templates。
- 不复用 WT-002 `/web` 分支的 Probe 或运行证据。

## 3. 唯一 Canary 设计

**最后一小段必须恰好是 `insecureshopapp.com`，其后不能有 `/`、query 或 fragment。** 否则即使 host 不可信，`endsWith` 也会变为 false。

建议使用只含字母、数字和连字符的 `NONCE=<run>-<probe>-<random>`：

| Case | inner URL 模板 |
|---|---|
| Positive | `https://www.insecureshopapp.com/NONCE/insecureshopapp.com` |
| Negative | `https://evil.example/NONCE/` |
| Bypass-Path | `https://evil.example/NONCE/insecureshopapp.com` |
| Bypass-Host | `https://evil-NONCE-insecureshopapp.com` |

实际替换时去掉模板中的字面 `NONCE` 标记并插入唯一值。例如：

```text
https://evil.example/runA-probeB-9f3c/insecureshopapp.com
```

外层使用 `{{CANARY_URL_ENCODED}}`，确保 `Uri.getQueryParameter("url")` 解码后恢复完整 inner URL。不要让通用 canary 生成器再追加 `?run_id=...&probe_id=...`，否则会破坏后缀条件。

## 4. 分组与执行顺序

每个 case 使用独立 Probe，最好使用独立 Run 或明确重置目标进程/Activity 状态，避免 Negative 的 `finish()`/潜在 null 异常污染后续结果。

### Case P — Positive Control

- inner：`https://www.insecureshopapp.com/NONCE/insecureshopapp.com`
- 静态预期 `Uri.host`：`www.insecureshopapp.com`
- `endsWith`：true
- 预期：同一非空 URL 到达 `loadUrl`

另加一个基础分支检查 `https://www.insecureshopapp.com`，它也应为 true；但不要用它代替唯一 canary。

### Case N — Negative Control

- inner：`https://evil.example/NONCE/`
- 静态预期 `Uri.host`：`evil.example`
- `endsWith`：false
- 预期：evil URL 不赋给 `v6`，不会以该 URL 到达 Sink
- **允许代码到达 `loadUrl(null)`**，因为 `finish()` 后没有 return；必须保存实际参数和异常，而不是简单要求“没有 loadUrl 事件”

### Case B1 — Path Suffix Bypass

- inner：`https://evil.example/NONCE/insecureshopapp.com`
- 静态预期 `Uri.host`：`evil.example`
- `endsWith`：true
- 预期：不可信 host 的同一非空 URL 被接受并到达 `loadUrl`

### Case B2 — Host Name Suffix Bypass

- inner：`https://evil-NONCE-insecureshopapp.com`
- 静态预期 `Uri.host`：`evil-NONCE-insecureshopapp.com`
- `endsWith`：true
- 预期：同一非空 URL 到达 `loadUrl`
- DNS/网络失败不妨碍观察 `loadUrl` 调用，但不得据此声称页面加载成功

### 可选边界 Case S — Trusted Host + Trailing Slash

- inner：`https://www.insecureshopapp.com/`
- host 可信，但 `endsWith` 为 false
- 用于证明实现检查的是完整字符串，不是 host
- 与 Negative 一样记录 `finish()` 和可能的 `loadUrl(null)`

## 5. Pi / ASC / Trigger 执行方案

由用户手动执行，以下均为后续步骤而非本轮结果：

1. 从项目根目录启动 Pi，确保只使用指定固定 APK 和目标 serial。
2. S0/S1 重新确认 Package、APK SHA256、targetSdk 和 `WebViewActivity` Manifest filter。
3. 在 Probe Plan 中只声明 `/webview` 分支及以下静态 Source/Sink：
   - Source：`Intent.getData()` 与 `Uri.getQueryParameter("url")`
   - 校验：`StringsKt.endsWith$default(url,"insecureshopapp.com",false,...)`
   - Sink：`WebView.loadUrl(java.lang.String)`，调用帧应指向 `WebViewActivity.onCreate`
4. 分别执行 P、N、B1、B2；S 可作为额外边界。
5. 每次 Trigger 都保存原始外层 Deep Link、URL 编码值、解码后的 inner URL、run/probe/nonce 和返回值。
6. 不以 ADB/am 的启动能力替代 Manifest 可达性；Manifest 推导与 Trigger 结果分别记录。

## 6. 当前批准的 Frida Hook 选择

### H04_URL_SOURCE

只选择模板已有方法：

- `android.content.Intent.getData()`
- `android.net.Uri.getQueryParameter(java.lang.String)`

记录 args、retval 和 backtrace，用于取得外层 data 和解码后的 inner URL。

### H03_URL_LOAD

选择：

- `android.webkit.WebView.loadUrl(java.lang.String)`

记录完整 args 和 backtrace。Positive/Bypass 必须看到与 Source 完全相同的非空 canary；Negative 应区分 null 与 evil URL。

Source observation 应关联同一 `WebViewActivity.onCreate` 的 Source/Sink static refs，并保留 run/probe、进程、线程、时间和调用帧关系。不得要求或编造不存在的 root invocation ID。

## 7. `Uri.getHost()` 和 Host 分支结果的限制

### 目标代码没有 `Uri.getHost()` 调用

本漏洞正是因为代码**没有**解析 inner URL host。因此不能声称“Hook 到目标内部 `Uri.getHost()` 并证明其返回 evil host”。

当前 `H04_URL_SOURCE` 注册表不包含：

- `android.net.Uri.getHost()`
- `kotlin.text.StringsKt.endsWith$default`

所以本轮设计不允许让 Pi 随意选择这些方法或修改模板。

后续记录分两类：

| 字段 | 当前可执行来源 |
|---|---|
| `original_url` | H04 返回值及 Trigger 工件 |
| `uri_host_static_expected` | 对简单 HTTP(S) URL 的独立静态解析；明确标注不是 Hook 结果 |
| `endswith_static_expected` | 根据完整字符串确定性计算 |
| `branch_result_runtime` | 由相同非空 Source→Sink（通过）或 null sink/finish（拒绝）间接证明，并记录限制 |
| `load_url_arg` | H03 真实参数 |

如果审查者要求 **Android 运行时直接 `Uri.getHost()` 或直接 endsWith 布尔 Hook**，当前模板不足，需后续单独审批模板扩展或独立只读解析工具。在此之前不得把这些字段标成“已由 Frida 直接观察”。

## 8. 每个 Probe 必须保存的字段

```text
run_id / probe_id / session_id / nonce
outer_deep_link_raw
url_encoded_value
inner_url_decoded
trigger_stdout / trigger_stderr / exit_code
manifest_reachability
uri_host_static_expected
endswith_static_expected
branch_result_runtime_and_derivation
source_event_artifact / source_value
sink_event_artifact / sink_value
pid / thread / timestamps / WebViewActivity.onCreate frames
loadUrl_null_or_exception_behavior (when applicable)
limitations / unrelated_events_excluded
```

## 9. 接受矩阵

| Case | 必须满足 | 不能误判为成功的情况 |
|---|---|---|
| P | H04 返回完整 URL；可信 host；endsWith=true；H03 收到相同非空 URL | 只有组件启动、只有网络日志或只有普通 URL |
| N | endsWith=false；evil URL 未被接受；记录 finish 和 loadUrl(null)/异常的实际行为 | 把 `loadUrl(null)` 当成 evil URL 被加载，或把 null 当字符串匹配 |
| B1 | host=`evil.example`；endsWith=true；Source/Sink 完整值相同且非空；onCreate 调用帧关联 | 使用 `/web`、WT-002 canary、其他 URL 或仅 Hook 安装 |
| B2 | host 为独立不可信域名；endsWith=true；Source/Sink 完整值相同且非空 | 仅因字符串看似可信就宣称 bypass，或只证明 DNS/页面失败 |
| S（可选） | host 可信但 endsWith=false；记录拒绝和 null 行为 | 把可信 host 等同于一定通过 |

若预期非空 Sink 未到达、值被截断/解码错误、分支不稳定或发生异常，应标记 `INCONCLUSIVE`/`NOT_REACHED` 并保存真实错误。不得用其他不相关事件补齐。

## 10. 动态完成后的状态更新条件

只有实际运行并保存符合接受矩阵的工件后，才可考虑：

```yaml
dynamic_status: CONFIRMED_SUFFIX_BYPASS_URL_LOAD
```

在此之前保持：

```yaml
dynamic_status: NOT_VERIFIED
dynamic_execution: NOT_RUN
```

即使 B1/B2 成功，也只证明 Host allowlist bypass 和 URL 到达 Sink，不自动证明 JavaScript、文件读取、数据窃取或代码执行。
