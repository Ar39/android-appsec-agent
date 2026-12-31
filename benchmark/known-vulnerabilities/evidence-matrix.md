# InsecureShop 19-Item Evidence Matrix

复核日期：2026-12-31。

本矩阵将公开来源、固定 APK 实现、安全条件、验证方法和结论分开。完整调用链、前提、防护和证据文件位于 `inventory.yaml` 的 `apk_verification` 与 `evidence_trace` 节点。

## 固定目标与完整性

- APK：`InsecureShop.apk`
- SHA256：`a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- Package / targetSdk / Android：`com.insecureshop` / 29 / 13
- 证据文件哈希清单：`evidence/evidence-sha256.txt`
- 官方来源：`references/official-insecureshop-readme.md` 的第 1–19 项；第三方来源在 YAML 的 `supplementary_sources` 单独记录。

## 五层证据等级

矩阵中的 `I/D/C/T/X` 依次表示：

1. `I`：代码中存在相关实现。
2. `D`：存在潜在危险行为。
3. `C`：攻击者输入或攻击面得到支持。
4. `T`：攻击者能够触发该行为。
5. `X`：已经证明或可由完整静态链建立安全影响。

| 缩写 | 含义 |
|---|---|
| C | Confirmed，代码/配置事实已确认 |
| P | Potential，只有潜在危险，适用性未确认 |
| S | Statically supported，静态代码支持但运行未证实 |
| SP | Static path only，只有静态可达路径 |
| R | Runtime confirmed，真实运行到达 |
| RE | Runtime entry only，只到达外部入口，目标边界未到达 |
| U | Unverified，未验证 |
| SE | Statically established，完整静态链足以支持所述范围内影响 |
| RL | Runtime confirmed with limited association，运行值/上下文匹配但调用关联有限 |

**I/D/C/T/X 不得互相替代。** 特别是 `RE≠R`，`SP≠R`，危险配置不等于 `X`。

## 19 项快速矩阵

| ID / 漏洞 | Public Reference | APK Implementation / Evidence | I/D/C/T/X | 验证结果 / 置信度 | Remaining Gap |
|---|---|---|---|---|---|
| KVI-001<br>Hardcoded Credentials | 官方第 1 项；补充：Vulnerability #2: Hardcoded Credentials | `com.insecureshop.util.Util.getUserCreds`<br>`com.insecureshop.util.Util.verifyUserNamePassword`<br>`com.insecureshop.LoginActivity.onLogin`<br>证据：`benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/util/Util.smali#getUserCreds`<br>另有 2 个证据引用 | `C/C/C/SP/SE` | **CONFIRMED_VULNERABLE** / HIGH | No runtime login was needed for the scoped static credential finding; no claim about remote authentication. |
| KVI-002<br>Insufficient URL Validation | 官方第 2 项；补充：Vulnerability #5: Insufficient URL Validation | `com.insecureshop.WebViewActivity.onCreate`<br>证据：`benchmark/known-vulnerabilities/evidence/AndroidManifest.xml#WebViewActivity`<br>另有 3 个证据引用 | `C/C/C/R/RL` | **CONFIRMED_VULNERABLE** / HIGH | Root invocation association remains unavailable; script execution and file exfiltration are outside this result. |
| KVI-003<br>Weak Host Validation Check | 官方第 3 项；补充：Vulnerability #6: Weak Host Validation | `com.insecureshop.WebViewActivity.onCreate`<br>证据：`benchmark/known-vulnerabilities/evidence/AndroidManifest.xml#WebViewActivity`<br>另有 1 个证据引用 | `C/C/C/SP/SE` | **CONFIRMED_VULNERABLE** / HIGH | A runtime bypass probe would add coverage but is not present; the conclusion relies on deterministic string/control-flow semantics. |
| KVI-004<br>Arbitrary Code Execution | 官方第 4 项 | `com.insecureshop.LoginActivity.onLogin`<br>证据：`benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/LoginActivity.smali#onLogin`<br>另有 1 个证据引用 | `C/C/S/U/U` | **INCONCLUSIVE** / MEDIUM | Package visibility, exact malicious package installation and actual code execution remain unresolved. |
| KVI-005<br>Access to Protected Components | 官方第 5 项；补充：Vulnerability #11: Intent Redirection (Access to Protected Components) | `com.insecureshop.WebView2Activity.onCreate`<br>`com.insecureshop.PrivateActivity.onCreate`<br>证据：`benchmark/known-vulnerabilities/evidence/AndroidManifest.xml#WebView2Activity`<br>另有 9 个证据引用 | `C/C/R/R/R` | **CONFIRMED_VULNERABLE** / HIGH | PrivateActivity.loadUrl(canary) was not directly observed; the confirmed result is scoped to the non-exported component launch boundary. |
| KVI-006<br>Unprotected Data URIs | 官方第 6 项 | `com.insecureshop.WebViewActivity.onCreate`<br>`com.insecureshop.WebView2Activity.onCreate`<br>证据：`benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/WebViewActivity.smali#onCreate`<br>另有 2 个证据引用 | `C/C/S/SP/U` | **INCONCLUSIVE** / MEDIUM | Actual data URI navigation, attacker-controlled content and JavaScript execution evidence are missing. |
| KVI-007<br>Theft of Arbitrary | 官方第 7 项 | `com.insecureshop.ChooserActivity.onCreate`<br>`com.insecureshop.ChooserActivity.getFilename`<br>`com.insecureshop.ChooserActivity.makeTempCopy`<br>证据：`benchmark/known-vulnerabilities/evidence/AndroidManifest.xml#ChooserActivity`<br>另有 2 个证据引用 | `C/C/S/U/U` | **INCONCLUSIVE** / MEDIUM | The unusual URI conversion, provider/storage permissions and arbitrary app-private file impact remain unresolved. |
| KVI-008<br>Using Components with Known Vulnerabilities | 官方第 8 项；补充：Vulnerability #10: Using Components with Known Vulnerabilities | `net.gotev.uploadservice.UploadService (manifest-declared third-party service)`<br>证据：`benchmark/known-vulnerabilities/evidence/AndroidManifest.xml#UploadService` | `C/P/U/U/U` | **INCONCLUSIVE** / LOW | Affected version, attacker-controlled parameters, reachable vulnerable method and file exfiltration are all unverified. |
| KVI-009<br>Insecure Broadcast Receiver | 官方第 9 项；补充：Vulnerability #8: Insecure Broadcast Receiver | `com.insecureshop.AboutUsActivity.onCreate/onDestroy`<br>`com.insecureshop.CustomReceiver.onReceive`<br>`com.insecureshop.WebView2Activity.onCreate`<br>证据：`benchmark/known-vulnerabilities/evidence/AndroidManifest.xml#AboutUsActivity`<br>另有 3 个证据引用 | `C/C/C/SP/SE` | **CONFIRMED_VULNERABLE** / HIGH | Runtime receiver eligibility and navigation were not exercised; targetSdk 29 legacy registration behavior and complete static chain support the scoped conclusion. |
| KVI-010<br>AWS Cognito Misconfiguration | 官方第 10 项；补充：Vulnerability #7: AWS Cognito Misconfiguration | `res/values/strings.xml aws_Identity_pool_ID`<br>证据：`benchmark/known-vulnerabilities/evidence/strings.xml#aws_Identity_pool_ID` | `C/P/U/U/U` | **INCONCLUSIVE** / LOW | Current remote pool existence, unauthenticated credential flow and S3 permissions are unknown and time-dependent. |
| KVI-011<br>Insecure use of FilePaths in FileProvider | 官方第 11 项 | `androidx.core.content.FileProvider com.insecureshop.file_provider`<br>`com.insecureshop.ResultActivity.onCreate (possible grant deputy, unresolved)`<br>证据：`benchmark/known-vulnerabilities/evidence/provider_paths.xml#root-path`<br>另有 2 个证据引用 | `C/C/S/U/U` | **INCONCLUSIVE** / MEDIUM | A concrete grant path and sensitive file read are missing; direct external provider access is blocked by exported=false. |
| KVI-012<br>Use of Implicit intent to send a broadcast with sensitive data | 官方第 12 项；补充：Vulnerability #9: Use of Implicit intent to send a broadcast with sensitive data, Pages 9-10, Figure 9 and intent-sniffing discussion | `com.insecureshop.AboutUsActivity.onSendData`<br>证据：`benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/AboutUsActivity.smali#onSendData`<br>另有 1 个证据引用 | `C/C/S/SP/SE` | **CONFIRMED_VULNERABLE** / HIGH | A receiver-capture POC would add dynamic coverage; user action, stored credentials and receiver eligibility remain explicit preconditions. |
| KVI-013<br>Intercepting Implicit intent to load arbitrary URL | 官方第 13 项；补充：Vulnerability #13: Intercepting Implicit intent to load arbitrary URL | `com.insecureshop.ProductAdapter$onBindViewHolder$3.onClick`<br>`com.insecureshop.ProductListActivity.onCreate`<br>`com.insecureshop.broadcast.ProductDetailBroadCast.onReceive`<br>证据：`benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/ProductAdapter$onBindViewHolder$3.smali#onClick`<br>另有 4 个证据引用 | `C/C/S/U/U` | **INCONCLUSIVE** / MEDIUM | Actual resolution/hijack and a valid arbitrary-URL impact chain are missing; do not treat the fixed URL as attacker-controlled. |
| KVI-014<br>Insecure Implementation of SetResult in exported Activity | 官方第 14 项 | `com.insecureshop.ResultActivity.onCreate`<br>证据：`benchmark/known-vulnerabilities/evidence/AndroidManifest.xml#ResultActivity`<br>另有 1 个证据引用 | `C/C/C/SP/U` | **INCONCLUSIVE** / MEDIUM | The caller-visible result, system URI grant behavior and arbitrary provider impact remain unverified. |
| KVI-015<br>Insecure Content Provider | 官方第 15 项；补充：Vulnerability #14: Insecure Content Provider | `com.insecureshop.contentProvider.InsecureShopProvider.onCreate/query`<br>`com.insecureshop.util.Prefs.getUsername/getPassword`<br>证据：`benchmark/known-vulnerabilities/evidence/AndroidManifest.xml#InsecureShopProvider`<br>另有 3 个证据引用 | `C/C/C/SP/SE` | **CONFIRMED_VULNERABLE** / HIGH | A real query would add dynamic coverage; stored credentials and caller permission grant are explicit preconditions. |
| KVI-016<br>Lack of SSL Certificate Validation | 官方第 16 项；补充：Vulnerability #4: Lack of SSL Certificate Validation, Page 11, SSL Certificate Validation and Pinning | `com.insecureshop.util.CustomWebViewClient.onReceivedSslError`<br>`com.insecureshop.WebViewActivity.onCreate`<br>证据：`benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/util/CustomWebViewClient.smali#onReceivedSslError`<br>另有 3 个证据引用 | `C/C/S/SP/SE` | **CONFIRMED_VULNERABLE** / HIGH | Dynamic MITM/callback coverage is missing; the finding is scoped to WebViewActivity and non-null handlers. |
| KVI-017<br>Insecure Webview Properties Enabled | 官方第 17 项；补充：Patched Target apk; Vulnerability #12: Insecure Webview Properties Enabled | `com.insecureshop.WebViewActivity.onCreate`<br>`com.insecureshop.WebView2Activity.onCreate`<br>`com.insecureshop.PrivateActivity.onCreate`<br>证据：`benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/WebViewActivity.smali#onCreate`<br>另有 3 个证据引用 | `C/C/S/SP/U` | **INCONCLUSIVE** / MEDIUM | Controlled local content, JavaScript execution, target-file read and remote request are all unproven on Android 13. |
| KVI-018<br>Insecure Data Storage | 官方第 18 项；补充：Vulnerability #3: Insecure Data Storage | `com.insecureshop.LoginActivity.onLogin`<br>`com.insecureshop.util.Prefs.getInstance/setUsername/setPassword/getUsername/getPassword`<br>证据：`benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/LoginActivity.smali#onLogin`<br>另有 3 个证据引用 | `C/C/S/SP/SE` | **CONFIRMED_VULNERABLE** / HIGH | No direct sandbox read is claimed; local/debug access or a separate component is required for confidentiality impact. |
| KVI-019<br>Insecure Logging | 官方第 19 项；补充：Vulnerability #1: Insecure Logging, Pages 9-10, intent sniffing and credential log figures | `com.insecureshop.LoginActivity.onLogin`<br>证据：`benchmark/known-vulnerabilities/evidence/smali/com/insecureshop/LoginActivity.smali#onLogin` | `C/C/S/SP/SE` | **CONFIRMED_VULNERABLE** / HIGH | Logcat collection was not performed; ordinary third-party applications are not assumed to have cross-app log access. |

## 状态汇总

最终验证日志：`evidence/verification-log-final-20261231.txt`。

- `CONFIRMED_VULNERABLE`：10 项。
- `CONFIRMED_NOT_VULNERABLE`：0 项。
- `IMPLEMENTATION_PRESENT_NOT_EXPLOITABLE`：0 项。
- `INCONCLUSIVE`：9 项。
- `NOT_VERIFIED`：0 项（所有条目均有固定 APK 检查，但其中 9 项的最终可利用性仍不确定）。

## WT-006 证据特别说明

- 静态证据：`WebView2Activity` 外部入口、BROWSABLE filter、`extra_intent → startActivity`、无目标限制、`PrivateActivity exported=false`。
- 负向控制：外部 UID 10298 直接启动 PrivateActivity，被系统以 `not exported from uid 10292` / `SecurityException` 拒绝。
- 正常对照：普通 URL string extra 启动 WebView2Activity，并出现 `Displayed`。
- 正向证据：外层 WebView2 来自 UID 10298，随后 PrivateActivity 由目标 UID 10292 启动，并出现 `Displayed`。
- 等级：`I=C, D=C, C=R, T=R, X=R`；**跨非导出组件启动已运行确认**。WT-006 已正式升级为 `VULNERABLE`，动态为 `CONFIRMED_EXTERNAL_PRIVATE_ACTIVITY_LAUNCH`。
- 范围限制：未直接 Hook `PrivateActivity.loadUrl(canary)`，不将该 sink 声称为动态已验证。完整证据：`evidence/wt006/execution-report.md`。
- 设备时间线：初次离线；`2026-12-31T01:53:06Z` 测试成功；最终 `2026-12-31T02:10:32Z` 查询设备仍在线，session 已释放、测试程序已卸载。

## 采用限制

- Part 2 的修改版 APK 与学术论文的修改/重打包实验均不用于填补固定 APK 的安全影响层。
- 历史 Finding 文本不是动态证据；只接受对应 APK 哈希的 Trigger、Hook/Session 工件。
- 未找到 API 不是不存在证明；动态未执行或未到达均保留在 `remaining_gap`。
