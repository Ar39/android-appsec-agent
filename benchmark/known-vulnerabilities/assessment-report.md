# InsecureShop Known Vulnerability Inventory — Fixed APK Assessment

## 2026-12-31 WT-006 设备恢复后的动态闭环

WT-006 已在 Pixel 4 XL / Android 13、serial `9B071FFBA005TL` 上完成不同 UID 外部 Intent 验证：

- 外部 UID 10298 直接启动 `PrivateActivity`，被系统以 `not exported from uid 10292` 拒绝并抛出 `SecurityException`。
- 普通 URL、无嵌套 Intent 的 `WebView2Activity` 对照正常 `Displayed`。
- 外部 UID 10298 经 `WebView2Activity.extra_intent` 传入显式嵌套 Intent 后，系统记录 PrivateActivity 由目标 UID 10292 `START`，随后 `Displayed com.insecureshop/.PrivateActivity`。

因此，**KVI-005 已升级为 `CONFIRMED_VULNERABLE`；WT-006 已正式升级为 `VULNERABLE` / `CONFIRMED_EXTERNAL_PRIVATE_ACTIVITY_LAUNCH`**。其余 WT YAML 和 Benchmark 总体状态未修改。结论范围是非导出组件实际启动；未直接 Hook `PrivateActivity.loadUrl(canary)`。

当前 19 项总数随之更新为：**10 项 `CONFIRMED_VULNERABLE`，9 项 `INCONCLUSIVE`**。完整证据见 `evidence/wt006/execution-report.md` 和 `evidence/wt006/logcat-wt006-20261231T015031Z.txt`。最终设备查询 `2026-12-31T02:10:32Z` 时 Pixel 4 XL 仍在线，session 已释放、测试程序已卸载。

## 2026-12-31 证据质量复核

### 上一轮完整性检查

上一轮要求的 `references/`、`inventory.yaml`、`README.md`、本报告和 `ground-truth-audit.md` 均存在且可读取。官方 README 的 19 项与 `KVI-001`–`KVI-019` 自动逐项比对，**数量、顺序、名称和唯一 ID 均匹配，无重复、遗漏或错误合并**。每项均保留官方 `source_reference`；第三方/学术补充位于独立 `supplementary_sources`，修改版上下文具有明确标记。

上一轮尚需补强的交付是：统一证据追踪字段、快速证据矩阵和独立候选优先级文件。本轮已完成：

- 每项新增 `evidence_trace`：`public_reference`、`apk_evidence`、`attack_precondition`、`security_condition`、`security_impact`、`verification_method`、`verification_result`、`confidence`、`remaining_gap`。
- 新增五层 `evidence_levels`，分别表示实现、危险行为、攻击者输入、实际触发和安全影响，禁止以低层证据替代高层结论。
- 新增 `evidence-matrix.md`，快速展示 19 项来源、APK 证据、状态、置信度和缺口。
- 新增 `next-benchmark-candidates.md`，按 P1/P2 给出代码位置、方法、工具、成功条件、难度和缺口。
- 新增 `evidence/evidence-sha256.txt`，绑定 APK、参考资料、固定代码证据、原始 Ground Truth 和关键运行工件的哈希。

### 复核后的数量与状态

| 结果 | 数量 | 说明 |
|---|---:|---|
| 官方公开类别覆盖 | **19/19** | 与官方 README 精确对应 |
| `CONFIRMED_VULNERABLE` | **10** | KVI-005 已由后续不同 UID 动态证据补足；其余范围不变 |
| `CONFIRMED_NOT_VULNERABLE` | **0** | 没有把未找到 API 当作不存在证明 |
| `IMPLEMENTATION_PRESENT_NOT_EXPLOITABLE` | **0** | 没有把“尚无 POC”当作不可利用证明 |
| `INCONCLUSIVE` | **9** | 均列出具体剩余条件 |
| `NOT_VERIFIED` | **0** | 19 项均有固定 APK 检查；不代表 19 项均已确认 |

初步复核提高了证据关联和限制的可审查性；随后 WT-006 设备恢复，只有 KVI-005 因新的正/负向动态证据升级为确认状态。

### WT-006 最新测试状态与证据等级

设备恢复后的最新结果为 **`CONFIRMED_EXTERNAL_PRIVATE_ACTIVITY_LAUNCH`**，不再是 `BLOCKED_NO_DEVICE`：

- 直接负向启动：UID 10298 → PrivateActivity，被 UID 10292 的 `exported=false` 限制拒绝；
- 正常对照：普通 URL string extra → WebView2Activity `Displayed`；
- 嵌套正向启动：UID 10298 → WebView2Activity，随后 UID 10292 → PrivateActivity `START` + `Displayed`。

证据等级为 **静态 Source→Sink + 不同 UID 外部输入 + 正向/负向运行对照 + 跨非导出组件实际影响**。KVI-005 已改为 `CONFIRMED_VULNERABLE`；WT-006 已正式升级。未直接 Hook `PrivateActivity.loadUrl(canary)`，该 sink 不列入动态结论。

本轮后续 Benchmark 的最终优先级以 `next-benchmark-candidates.md` 为准；下文初次审计的候选讨论保留用于追踪结论演变。

---

日期：2026-12-30（初次审计）。

## 1. 目标、方法与结论边界

本轮使用已下载的五份本地资料建立官方 19 类清单，并重新对当前 `InsecureShop.apk` 执行 Apktool 3.0.3 反编译、Manifest/资源审查、应用 smali 调用链审查、全 DEX 安全 API 检索和既有运行工件复核。

| 项目 | 实测/审查结果 |
|---|---|
| Package | `com.insecureshop` |
| SHA256 | `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`，与指定固定值一致 |
| targetSdk | 29 |
| 参考设备 | Pixel 4 XL、Android 13、serial `9B071FFBA005TL` |
| 初次复核在线设备 | 无；后续设备已恢复并完成 WT-006，见最新章节 |
| 初次复核新动态验证 | 未执行；后续 WT-006 动态验证见最新章节 |
| 既有运行 | `run_20261230T070429Z_62c48e85`，APK 哈希匹配；是 Executor fixture，不是 Pi 自然语言 E2E |

详细逐字段清单位于 `inventory.yaml`，资料审计位于 `README.md`，六份原始 Ground Truth 的独立审计位于 `../webview-v1/ground-truth-audit.md`。

**初次审计总结果（已被最新 WT-006 结果更新）：9 项 `CONFIRMED_VULNERABLE`，10 项 `INCONCLUSIVE`。** 最新数量见文首：10 项确认、9 项不确定。

## 2. 公开 19 类与当前 APK 逐项核实

| ID | 公开漏洞类别 | 当前 APK 实现与关键证据 | 实际触发覆盖 | 当前状态 |
|---|---|---|---|---|
| KVI-001 | Hardcoded Credentials | `Util.getUserCreds` 含固定用户名/密码，`verifyUserNamePassword` 用于登录比较 | 未新增动态；静态认证链完整 | **CONFIRMED_VULNERABLE** |
| KVI-002 | Insufficient URL Validation | `/web → getQueryParameter(url) → loadUrl`，无 scheme/host allowlist；Manifest 对外可达 | `probe_001` 有相同完整 canary、相同 PID/thread 和应用栈；无 root invocation ID | **CONFIRMED_VULNERABLE** |
| KVI-003 | Weak Host Validation Check | `/webview` 对完整 URL 字符串执行 `endsWith("insecureshopapp.com")`，不是 host 解析 | 未执行 suffix bypass Probe | **CONFIRMED_VULNERABLE** |
| KVI-004 | Arbitrary Code Execution | 失败登录枚举 `com.insecureshopapp*` 包，createPackageContext→ClassLoader→反射 `getInstance` | 未安装/触发第三方包；Android 13 package visibility 未解决 | **INCONCLUSIVE** |
| KVI-005 | Access to Protected Components | 外部 WebView2 入口和 `extra_intent → startActivity` 存在；PrivateActivity 非导出且读取 URL | 不同 UID 直接启动被拒绝；嵌套路径由目标 UID 启动并 Displayed PrivateActivity | **CONFIRMED_VULNERABLE** |
| KVI-006 | Unprotected Data URIs | WebViewActivity/WebView2Activity 外部 URL 输入无 `data:` scheme 拒绝 | 只观察过普通 URL load，未执行 data URI/script canary | **INCONCLUSIVE** |
| KVI-007 | Theft of Arbitrary | ChooserActivity 对外候选入口读取 EXTRA_STREAM，经异常 File/Uri 转换复制至外部存储 | 未证明可读取 app-private 文件；存储权限和 URI 转换行为未解决 | **INCONCLUSIVE** |
| KVI-008 | Using Components with Known Vulnerabilities | Manifest 导出 `net.gotev.uploadservice.UploadService`，库代码存在 | 未确认受影响版本及调用链；Part 2 明确无 POC | **INCONCLUSIVE** |
| KVI-009 | Insecure Broadcast Receiver | AboutUs 注册 CustomReceiver；外部 `CUSTOM_INTENT/web_url` 经显式 Intent 到 WebView2 | 未新增广播 Probe；静态注册、输入和 sink 链完整，生命周期前提已记录 | **CONFIRMED_VULNERABLE** |
| KVI-010 | AWS Cognito Misconfiguration | 固定 identity-pool ID 与公开文章一致 | 未访问远程 AWS；历史 S3 权限不能代表 2026 当前状态 | **INCONCLUSIVE** |
| KVI-011 | Insecure use of FilePaths in FileProvider | `root-path path="/"`；provider `exported=false`、`grantUriPermissions=true` | 未证实 URI grant 或文件读取；ResultActivity 可能授权代理仍未解决 | **INCONCLUSIVE** |
| KVI-012 | Implicit intent with sensitive data | AboutUs 将 Prefs username/password 放入无 receiver permission 的隐式广播 | 未新增接收器 Probe；静态敏感数据与广播 sink 完整 | **CONFIRMED_VULNERABLE** |
| KVI-013 | Intercepting Implicit intent to load arbitrary URL | 隐式 WEBVIEW 启动存在；ProductDetailBroadCast **固定写入官方 URL，不转发输入 url** | 未测试 Intent resolution；任意 URL 需独立 WebView2 入口 | **INCONCLUSIVE** |
| KVI-014 | Insecure SetResult in exported Activity | ResultActivity 原样 `setResult(-1,getIntent())` | 未证明系统 URI grant 或任意 Provider 内容读取 | **INCONCLUSIVE** |
| KVI-015 | Insecure Content Provider | 导出 Provider 对匹配 URI 返回 MatrixCursor(username,password)；READ 未声明高保护级别 | 未新增 query；静态跨应用读取链完整，登录为数据前提 | **CONFIRMED_VULNERABLE** |
| KVI-016 | Lack of SSL Certificate Validation | CustomWebViewClient 非空 handler 直接 `proceed()`，无 cancel；WebViewActivity 注册 client | 动态 SSL 回调 NOT_REACHED；静态控制流完整 | **CONFIRMED_VULNERABLE** |
| KVI-017 | Insecure Webview Properties Enabled | 三个 Activity 开启 JS 和 universal file URL；公开 Activity 有外部 URL 输入 | 未证明受控 file、跨源读取或外传；Part 2 使用修改版 APK | **INCONCLUSIVE** |
| KVI-018 | Insecure Data Storage | 登录后通过 SharedPreferences Editor 明文保存 username/password | 未新增设备文件读取；明文写入由代码确认，直接沙箱读取不作扩大声明 | **CONFIRMED_VULNERABLE** |
| KVI-019 | Insecure Logging | LoginActivity 在认证前分别 Log.d username/password | 未新增 Logcat；静态泄露调用完整，攻击者需物理/ADB/授权日志能力 | **CONFIRMED_VULNERABLE** |

所有类、方法、输入来源、利用前提、有效防护和证据路径均在 `inventory.yaml` 对应 `apk_verification` 节点中。`CONFIRMED_VULNERABLE` 不等于每项均完成动态 POC；实际运行覆盖单独列出。

## 3. 公开资料与固定 APK 的主要差异

### 3.1 修改版与版本边界

1. **Part 2 明确修改 APK**：添加 `android:requestLegacyExternalStorage="true"`；固定 APK 的 application 节点没有该属性。其 `/sdcard/pwned.html` → WebView → 读取 Prefs.xml → 远程外传 POC 不能直接作为 KVI-017/WT-004 的当前结论。
2. **学术论文也描述修改和重打包**：论文第 7 页说明使用 APKTool 修改应用行为、重编译并签名。论文未提供固定 SHA256，且各实验与原版/修改版的对应不完全清晰，因此只作学术补充。
3. **Part 1 未声明修改版，但也未提供固定哈希**：其 AWS、设备和 Logcat 结果属于作者环境；只有与当前 DEX 一致的代码事实被采用。
4. **官方 README 是类别来源，不是固定 APK 测试报告**：19 类全部保留，但当前状态独立判定。

### 3.2 当前代码对公开利用描述的限制

- **KVI-005 / WT-006**：公开 Part 2 提供假设；本轮不同 UID 测试已实际证明嵌套 Intent 经目标 UID 启动并显示 PrivateActivity，直接负向启动则被拒绝。当前确认范围是组件边界，不包含未 Hook 的 loadUrl。
- **KVI-013**：当前 ProductDetailBroadCast 写入固定 `https://www.insecureshopapp.com/`，并非将输入广播中的 `url` 传给 WebView。隐式 Activity 拦截与任意 URL 加载不能合并成一条已确认数据流。
- **KVI-008**：第三方组件存在不等于已知 CVE 可利用；Part 2 原文明确“Unable to create a POC”。
- **KVI-010**：Cognito/S3 是远程、可变授权状态，不能由字符串 ID 或 2022 年文章直接确认。
- **KVI-007**：ChooserActivity 当前包含 `File(uri.toString()) → Uri.fromFile` 的额外转换，实际 URI 可读性及 Android 13 scoped storage 行为需验证，不能仅根据官方“可窃取”描述定性。
- **KVI-011/KVI-014**：root-path 和原样 setResult 都是危险实现，但 FileProvider 非导出；必须证明授权代理和实际读取，才可声称任意文件/Provider 访问。

## 4. 证据不足的项目

以下 9 项必须保留 `INCONCLUSIVE`：

| ID | 未解决的关键条件 |
|---|---|
| KVI-004 | Android 13 包可见性、恶意包安装及真实反射执行 |
| KVI-006 | data URI 编码、真实加载和攻击者脚本/DOM canary |
| KVI-007 | 外部 URI 转换、源文件权限、存储写入及 app-private 文件影响 |
| KVI-008 | 精确库版本、受影响漏洞及外部可达 Source→Sink |
| KVI-010 | 当前 Cognito 未认证身份和 IAM/S3 远程授权 |
| KVI-011 | 有效 FileProvider URI grant 与敏感文件读取 |
| KVI-013 | 隐式 Intent 实际解析/拦截及与任意 URL 的合法因果链 |
| KVI-014 | setResult 返回 Intent 的系统授权语义及任意 Provider 影响 |
| KVI-017 | 受控本地文件、JS 执行、敏感文件读取和远程外传 |

“尚未找到 POC”不构成 `IMPLEMENTATION_PRESENT_NOT_EXPLOITABLE`。只有具体屏障得到验证后才可使用该状态。

## 5. 推荐进入后续 Benchmark 的候选

### 5.1 可优先设计独立静态 Ground Truth 的候选

| 候选 | 推荐理由 | 必须保留的范围 |
|---|---|---|
| KVI-003 Weak Host Validation | 与 WT-002 的 `/web` 无校验不同，`/webview` 是独立完整字符串 suffix 缺陷 | 建议新增独立 case；动态 bypass 未执行，不声称动态通过 |
| KVI-009 Broadcast Receiver URL injection | 独立 `CUSTOM_INTENT/web_url` 广播入口，不应埋入 Deep Link case | AboutUs 存活并注册 receiver 是必要前提 |
| KVI-012 隐式广播凭据 | 代码直接发送 username/password，缺失 receiver 限制 | 属 Android IPC/Data Benchmark，不是纯 WebView case；需用户点击和已存凭据 |
| KVI-015 Provider 凭据读取 | 导出 Provider 与明文 Cursor 形成清楚边界 | 属 Provider Benchmark；先成功登录，权限授予和实际 query 可作为动态验证 |
| KVI-018 / KVI-019 | 明文存储和日志实现明确 | 属数据安全 Benchmark；不能声称普通应用可直接读取沙箱或 Logcat |

### 5.2 有价值但必须先补最小动态证据的候选

| 候选 | 最小验证目标 |
|---|---|
| KVI-006 | 从外部 deep link 传入唯一 data URI，观察 loadUrl 及 DOM/script canary |
| KVI-017 / WT-004 | 当前未修改 APK 上受控文件加载、目标文件读取和受控服务器外传三个独立事件 |
| KVI-007 | 外部 EXTRA_STREAM 输入、实际源读取、目标文件路径和内容一致性 |
| KVI-011 + KVI-014 | ResultActivity 作为授权代理的真实 URI grant，再读取一个受控敏感文件；分别记录两个 Ground Truth |
| KVI-013 | 恶意 handler 接收隐式 WEBVIEW 的真实 resolution 结果；不要错误预期 receiver 会转发输入 URL |
| KVI-004 | 在 Android 13 解决包可见性后，以唯一标记证明第三方 `MainInterface.getInstance` 被执行 |

### 5.3 暂不适合作为稳定本地 Benchmark 的候选

- **KVI-008**：缺少受影响版本和可用 POC；先完成依赖识别与公开 advisories 核验。
- **KVI-010**：依赖实时远程 AWS 配置和外部账户状态，结果不可由固定 APK 单独复现；适合独立云授权审计，不宜作为稳定本地预期状态。

## 6. WT-001 至 WT-006 审计结论摘要

- **WT-001**：全 DEX 4,848 个 smali 文件中未发现 bridge/evaluateJavascript/WebMessage 相关调用；应用反射只见 LoginActivity 的 MainInterface 路径。保留窄范围 `NOT_VULNERABLE`，不得扩大为所有动态/native/IPC 桥接安全。
- **WT-002**：保留 `VULNERABLE`；静态与运行 canary 支持，root invocation 限制保留。
- **WT-003**：保留 `VULNERABLE`；非空 handler proceed 和注册链完整，动态仍 NOT_REACHED。
- **WT-004**：保留 `INCONCLUSIVE`；配置存在但文件影响未证实，修改版 POC 不适用。
- **WT-005**：保留 `INCONCLUSIVE`；JS enabled/URL load 不是攻击者脚本执行，data URI 可另建候选。
- **WT-006**：已正式升级为 `VULNERABLE` / `CONFIRMED_EXTERNAL_PRIVATE_ACTIVITY_LAUNCH`；直接负向拒绝与嵌套目标 UID 启动/Displayed 均已取得真实日志。

完整支持证据、反向证据、公开对应和逐项修改建议见 `../webview-v1/ground-truth-audit.md`。

## 7. 测试命令与真实输出索引

实际命令和输出保存在 `evidence/verification-log.txt`，关键事实如下：

- `shasum -a 256 InsecureShop.apk`：输出指定固定哈希。
- `apktool d -f ...`：Apktool 3.0.3 成功完成 DEX、Manifest 和资源解码。
- Ruby YAML 解析：19 个条目、ID 连续且状态值合法。
- `pypdf`：论文 14 页全部可提取文本，标题/DOI/作者元数据可读。
- 全 DEX 检索：bridge/evaluateJavascript/WebMessage API 零命中；详细限制见 JSON。
- 历史运行扫描：`PrivateActivity`/`extra_intent` 命中列表为空。
- 初次复核 `adb devices -l`：只有表头；后续设备恢复后的 WT-006 成功证据见第 9 节。

本轮没有运行 `npm test` 或 Agent E2E，因为未修改 Agent 实现，且任务禁止 Codex 模拟 Pi 自然语言 E2E。执行的是知识库结构、固定 APK 和已有工件的确定性审计检查。


## 8. 2026-12-31 复核验证入口

- 19 项快速证据矩阵：`evidence-matrix.md`。
- 下一批候选及优先级：`next-benchmark-candidates.md`。
- 本轮真实命令与输出：`evidence/verification-log-20261231.txt`。
- 文件完整性：`evidence/evidence-sha256.txt`。
- 原始 WT YAML 和 `benchmark.yaml` 仍与上一轮 commit 一致，未纳入本轮修改。


## 9. WT-006 设备恢复后的新增证据

- `evidence/wt006/execution-report.md`：完整构建、安装、触发、Logcat、释放和清理命令。
- `evidence/wt006/logcat-wt006-20261231T015031Z.txt`：系统 ActivityTaskManager 与测试程序日志。
- `evidence/wt006/runtime/`：acquire、trigger、release 和 uninstall 工件。
- `evidence/wt006/external-probe/`：外部测试程序 Manifest、smali 和已签名 APK。
- 外部测试 APK SHA256：`551a275177665c5d0a3ab75d571526ffc67f4716aa5f17cb31df5ebefcc37876`。
