# KVI-003 — Weak Host Validation Check：固定 APK 代码与绕过分析

分析日期：2026-12-31。本轮只做静态代码核实、候选输入推导和测试设计；**没有运行 Pi 或真实设备动态测试**。

## 1. 固定目标与证据一致性

| 项目 | 值 |
|---|---|
| Package | `com.insecureshop` |
| APK | `InsecureShop.apk` |
| SHA256 | `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd` |
| targetSdk | 29 |
| 受影响组件 | `com.insecureshop.WebViewActivity` |
| 受影响方法 | `onCreate(Landroid/os/Bundle;)V` |

实际执行：

```text
$ shasum -a 256 InsecureShop.apk
a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd  InsecureShop.apk

$ apktool d -f InsecureShop.apk -o /tmp/kvi003-apktool-20261231
I: Using Apktool 3.0.3 on InsecureShop.apk with 8 threads
...
I: Copying unknown files...

$ diff -q benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/WebViewActivity.smali /tmp/kvi003-apktool-20261231/smali/com/insecureshop/WebViewActivity.smali
$ diff -q benchmark/known-vulnerabilities/evidence/AndroidManifest.xml /tmp/kvi003-apktool-20261231/AndroidManifest.xml
# 两个 diff 均无输出，退出码均为 0
```

证据文件哈希：

- `WebViewActivity.smali`：`ae99b67fd16af6b2b884491a661cfe40c5d8c69ed3b32a0f3a1abd5ab097b0e3`
- `AndroidManifest.xml`：`2678605529eba15f6c72559908a44b605004926c4104f068d770611b2a88f38a`

因此，本报告使用的 Smali/Manifest 与指定 SHA256 的固定 APK 重新反编译结果一致。

## 2. 实际代码位置和完整数据流

### 2.1 外部入口

证据：`benchmark/known-vulnerabilities/evidence/AndroidManifest.xml:35-41`。

`WebViewActivity` 声明以下 filter：

- action：`android.intent.action.VIEW`
- categories：DEFAULT、BROWSABLE
- data：scheme=`insecureshop`、host=`com.insecureshop`

该 Activity 未显式声明 `android:exported`。在 targetSdk 29 的既有语义下，带 Intent Filter 的 Activity 对外可达；这属于 Manifest 推导，不是本轮新增设备触发结果。

外层 Deep Link 形式：

```text
insecureshop://com.insecureshop/webview?url=<URL-encoded inner URL>
```

### 2.2 `/webview` 分支与输入来源

证据：`benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/WebViewActivity.smali`。

| 行号 | 代码事实 |
|---|---|
| 240-255 | `getIntent().getData()` 取得外层 Deep Link；只在 data 非空时继续 |
| 272-324 | 先比较 `/web`，随后通过 `StringsKt.equals$default(..., "/webview", false, ...)` 选择本 Case 的 `/webview` 分支 |
| 327-344 | 再次读取 `getIntent().getData()`，并调用 `Uri.getQueryParameter("url")`，结果进入 `v7` |
| 346-353 | 对 `v7` 做 null/Kotlin Intrinsics 检查；没有将其解析为新的 `Uri` 并读取 host |
| 355-361 | 对 **`v7` 完整字符串** 调用 `StringsKt.endsWith$default(v7, "insecureshopapp.com", false, ...)`；只有结果非零才进入 `:cond_4` |
| 363-381 | 判断成功后再次读取同一个 `url` query 参数，赋给 `v5`，再赋给 `v6` |
| 388-396 | `v6 == null` 时调用 `finish()`，但没有 `return`；随后无条件执行 `WebView.loadUrl(v6)` |
| 399-409 | `loadUrl` 后还将 `v6` 写入 `Prefs.setData` |

**被检查的字符串来自外部 Deep Link 的 `url` 查询参数，不是用户手动输入，也不是 `Uri.host`。**

### 2.3 校验逻辑的准确解释

目标代码等价于：

```kotlin
val input = intent.data!!.getQueryParameter("url")!!
var data: String? = null
if (input.endsWith("insecureshopapp.com")) {
    data = intent.data!!.getQueryParameter("url")
}
if (data == null) {
    finish()
}
webview.loadUrl(data)
```

`endsWith` 的 `ignoreCase` 使用默认 `false`，所以是区分大小写的完整字符串后缀比较。

本分支中没有发现：

- `Uri.parse(input).host` 或 `Uri.getHost()`；
- 对 inner URL scheme 的 `http`/`https` allowlist；
- 对 inner URL host 的精确比较或点边界子域比较；
- 后缀判断之后的额外 host/path 白名单。

外层 Deep Link 的 path 必须是 `/webview`，但这不校验 inner URL 的实际 host。

### 2.4 失败分支的额外边界

`finish()` 后没有 `return`。因此：

- “后缀检查失败”意味着不可信 URL 不会赋给 `v6`；
- 但代码仍可能执行 `loadUrl(null)`，并可能继续到 `Prefs.setData(null)`；
- 动态测试不能把“观察到一次 loadUrl 调用”直接当成校验通过，必须检查其参数是否为原始非空 URL；
- 本报告不预判 `loadUrl(null)` 在具体系统 WebView 中的异常/崩溃行为，后续应保存真实结果。

## 3. Positive / Negative / Bypass 候选分析

下表的 `Uri.host` 是对这些简单 hierarchical HTTP(S) URL 按 Android `Uri.parse(input).host` 语义作出的**静态解析预期**，不是设备运行测量。`endsWith` 结果由固定代码直接计算。

| 类型与原始 inner URL | 静态预期 `Uri.host` | 完整字符串 `endsWith("insecureshopapp.com")` | 后续分支 / `v6` | 是否有机会以该 URL 到达 `loadUrl` |
|---|---|---|---|---|
| Positive：`https://www.insecureshopapp.com` | `www.insecureshopapp.com`（可信） | **true** | 接受；`v6=原始 URL` | **是，非空原始 URL** |
| Positive（可加入唯一路径）：`https://www.insecureshopapp.com/demo/insecureshopapp.com` | `www.insecureshopapp.com`（可信） | **true** | 接受；`v6=原始 URL` | **是，非空原始 URL** |
| 边界： `https://www.insecureshopapp.com/` | `www.insecureshopapp.com`（可信） | **false**，因为末尾是 `/` | 拒绝；`v6=null`，调用 `finish()` | **不会以该 URL 到达；仍可能调用 `loadUrl(null)`** |
| Negative：`https://evil.example/` | `evil.example`（不可信） | **false** | 拒绝；`v6=null`，调用 `finish()` | **不会以 evil URL 到达；仍可能调用 `loadUrl(null)`** |
| Bypass：`https://evil.example/insecureshopapp.com` | `evil.example`（不可信） | **true**，可信字符串出现在 path 末尾 | 错误接受；`v6=原始 URL` | **是，非空攻击者 URL** |
| Host-suffix Bypass：`https://evil-insecureshopapp.com` | `evil-insecureshopapp.com`（不可信） | **true** | 错误接受；`v6=原始 URL` | **是，非空攻击者 URL** |

### 3.1 合法域名并不总能通过

`https://www.insecureshopapp.com/` 虽然是合法可信 host，但完整字符串以 `/` 结尾，不能通过该实现。Positive Control 应使用无尾随 `/` 的形式，或让 path 的最后一段也恰好为 `insecureshopapp.com`。

### 3.2 Path 后缀绕过

`https://evil.example/insecureshopapp.com` 的实际 host 是 `evil.example`。`insecureshopapp.com` 只是最后一个 path segment，但目标没有解析 host，所以完整字符串后缀判断为 true，原始 URL 被赋给 `v6` 并进入 `loadUrl`。

对应外层 Deep Link：

```text
insecureshop://com.insecureshop/webview?url=https%3A%2F%2Fevil.example%2Finsecureshopapp.com
```

外层 `Uri.getQueryParameter("url")` 解码后恢复为候选 inner URL。

### 3.3 Host 名称后缀绕过

`evil-insecureshopapp.com` 是一个不同的 host 名称，不是 `insecureshopapp.com` 的子域。由于目标只检查字符串后缀，没有 host 标签或点边界判断，它同样为 true。

对应外层 Deep Link：

```text
insecureshop://com.insecureshop/webview?url=https%3A%2F%2Fevil-insecureshopapp.com
```

如果预期白名单是精确域名及其子域，`evil-insecureshopapp.com` 明显不应被接受。

## 4. 漏洞结论和独立边界

静态代码已经足以支持以下**范围内结论**：

> 外部 Deep Link 的 `url` 参数被以完整字符串后缀而不是实际 `Uri.host` 进行校验。攻击者可以构造 host 不可信、但字符串以 `insecureshopapp.com` 结尾的 URL，使其通过 `/webview` 分支并以非空原始值进入 `WebView.loadUrl`。

因此，KVI-003 有充分依据设计为独立 Benchmark，草案可采用 `expected_status=VULNERABLE`、`static_status=CONFIRMED`。但**动态状态必须为 `NOT_VERIFIED`，因为本轮没有执行设备测试**。

本 Case 不直接证明：

- 任意 JavaScript 执行；
- 敏感文件读取或数据窃取；
- 任意代码执行；
- 完整应用接管；
- 页面网络加载成功或 renderer 内容呈现。

动态验证只需证明 Host 校验绕过和相同 URL 到达 Sink，不应扩大影响范围。

## 5. 与 WT-002 的独立性

| 项目 | WT-002 | KVI-003 / 拟议 WT-007 |
|---|---|---|
| 目标分支 | `/web` | `/webview` |
| 核心缺陷 | 外部 URL 未经过有效 scheme/host allowlist 便进入 loadUrl | 存在看似 Host 白名单，但错误地对完整 URL 字符串做 suffix 校验 |
| 检测目标 | Unvalidated Deep Link URL injection | Host allowlist / validation bypass |
| 必要输入 | 可进入 `/web` 的任意 URL | 必须使完整字符串以 `insecureshopapp.com` 结尾，同时实际 host 不可信 |
| 本报告是否使用其动态证据 | 否 | 否；WT-002 的 probe/canary 未被复用为 KVI-003 证据 |

两者可在攻击链上关联，但 Source 约束、校验逻辑、候选输入、预期分支和 Ground Truth 必须独立。

## 6. 证据缺口

1. 尚未用真实 Deep Link 运行 Positive、Negative 和 Bypass Probe。
2. 目标代码本身不调用 `Uri.getHost()`，当前 H04 模板也没有该方法；候选表中的 host 是静态解析预期，不是 Hook 结果。
3. 当前批准的 Hook 模板没有直接观察 Kotlin `endsWith` 布尔返回值的能力；后续需以非空 Source/Sink 关联和 null 对照证明分支结果，或另行审批模板扩展。
4. `loadUrl(null)` 的实际系统行为尚未验证，必须在 Negative Control 中记录而不能省略。
5. 未验证网络访问、页面渲染、JavaScript、文件或数据影响；这些均不属于当前静态结论。
