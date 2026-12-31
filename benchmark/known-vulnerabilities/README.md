# InsecureShop Known Vulnerability Inventory

## 范围与目标身份

本知识库以官方 README 的 **19 个公开漏洞类别**为主线，将公开披露与固定 APK 核实结果分离。它不是对公开文章的摘要替代，也不是可直接执行的 Benchmark。

2026-12-31 证据复核已补齐每项 `evidence_trace` 和五层证据等级；快速对照见 `evidence-matrix.md`，后续优先级见 `next-benchmark-candidates.md`，文件完整性见 `evidence/evidence-sha256.txt`。最终结构与哈希验证见 `evidence/verification-log-final-20261231.txt`。设备恢复后，KVI-005 已通过不同 UID 正向/负向测试确认，见 `evidence/wt006/execution-report.md`。

- Package：`com.insecureshop`
- APK：`InsecureShop.apk`
- 实测 SHA256：`a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`（与指定值一致）
- Manifest targetSdk：29
- 参考设备：Pixel 4 XL、Android 13、serial `9B071FFBA005TL`
- 设备状态时间线：初次检查离线；设备恢复后于 `2026-12-31T01:53:06Z` 完成 WT-006 外部测试；最终 `2026-12-31T02:10:32Z` 查询时 `9B071FFBA005TL` 仍在线，session 已释放、外部测试程序已卸载
- 主清单位置：`inventory.yaml`
- 当前 APK 证据：`evidence/`
- Ground Truth 审计：`../webview-v1/ground-truth-audit.md`

公开文章中的类名、POC、远程状态和 Finding 文本均不直接构成当前 APK 的 Ground Truth。

## 第一步：本地参考资料审计

以下五个文件均已实际打开并读取。Markdown 可按 UTF-8 读取；PDF 可由 `pypdf` 解析全部 14 页，且具有有效 PDF 文件头/文件尾。

### 1. `references/official-insecureshop-readme.md`

| 字段 | 核实结果 |
|---|---|
| 文件类型 | 原始 Markdown，文首另有本地来源注释 |
| 作者/机构 | Optiv InsecureShop contributors；README 同时声明后续开发迁移至 hax0rgb/InsecureShop |
| 原始 URL | https://raw.githubusercontent.com/optiv/InsecureShop/main/README.md |
| 发布日期 | 源文件未注明，不推测 |
| 内容覆盖 | 官方 19 类漏洞、项目用途、APK 获取与挑战提示 |
| 资料性质 | **官方原始资料**，是公开清单的起点 |
| 适用边界 | 未绑定本次 APK 哈希；每项仍由固定 APK 独立核实 |

### 2. `references/introducing-insecureshop.md`

| 字段 | 核实结果 |
|---|---|
| 文件类型 | 从原始 HTML 正文转换的 Markdown，保留链接和图片 |
| 作者/机构 | Gaurang Bhatnagar，项目作者 |
| 原始 URL | https://offsec.space/posts/introducing-insecureshop/ |
| 发布日期 | 2021-12-18T11:30:03+00:00 |
| 内容覆盖 | InsecureShop v1.0 的 19 类漏洞及早期 Android WebView、Content Provider、Intent Redirection 研究背景 |
| 资料性质 | **项目作者的原始介绍资料**，不是第三方复现 |
| 适用边界 | 公开分类和研究背景可信，但不能代替固定 APK 的代码或动态证据 |

### 3. `references/android-exploitation-part1.md`

| 字段 | 核实结果 |
|---|---|
| 文件类型 | 从原始 HTML 正文转换的 Markdown |
| 作者/机构 | Carlo Jae Avila（/path/to/pwn） |
| 原始 URL | https://path2pwn.carlojaeavila.dev/writeups/insecure-shop-android-pt1/ |
| 发布日期 | 2022-04-06 |
| 内容覆盖 | Insecure Logging、Hardcoded Credentials、Insecure Data Storage、SSL 校验、URL 校验、Weak Host Validation、AWS Cognito |
| 资料性质 | **第三方二次安全分析** |
| 适用边界 | 文章未给出本次固定 APK 的 SHA256，也未声明使用修改版；其设备、日志和 AWS 结果不是当前设备的运行证据 |

### 4. `references/android-exploitation-part2.md`

| 字段 | 核实结果 |
|---|---|
| 文件类型 | HackMD 下载端点返回的原始 Markdown，文首另有本地来源注释 |
| 作者/机构 | avilaaa（@avila-pwn-notes） |
| 原始 URL | https://hackmd.io/@avila-pwn-notes/rJLVhfhm5 |
| 发布日期 | 2022-04-07T08:09:18.056Z（页面 `createTime`）；更新于 2022-04-23T08:23:23.689Z |
| 内容覆盖 | Broadcast Receiver、隐式广播凭据、第三方组件、Intent Redirection、WebView 文件配置、隐式 Intent 拦截、Content Provider |
| 资料性质 | **第三方二次安全分析** |
| 修改版标记 | **明确使用修改版 APK**：添加 `android:requestLegacyExternalStorage="true"`，并提供修改版 Google Drive 链接；尤其影响 WebView 文件读取 POC |
| 其他边界 | “Using Components with Known Vulnerabilities”一节明确写明无法创建 POC；不能据此认定固定 APK 的库漏洞可触发 |

当前固定 APK 的 `application` 节点**没有** `requestLegacyExternalStorage` 属性，因此 Part 2 中向 `/sdcard` 写入并读取 `pwned.html` 的行为不能直接归因于当前 Benchmark APK。

### 5. `references/android-webview-security-research.pdf`

| 字段 | 核实结果 |
|---|---|
| 文件类型 | 原始 PDF 1.5，14 页；Zenodo 记录 MD5 与本地文件一致 |
| 作者/机构 | Adedeji Olaniyi Lamina、Moshood Folawiyo Yussuf、Toyosi Oyinloye、Pelumi Oladokun、Victor Kamalu Brown；World Journal of Advanced Research and Reviews |
| 原始 URL | https://zenodo.org/records/14906360/files/WJARR-2024-2588.pdf?download=1 |
| 发布日期 | 2024-08-30（Zenodo 记录） |
| 内容覆盖 | InsecureShop 静态/动态测试框架、硬编码凭据、URL/Host 校验、隐式广播凭据、日志、SSL 校验和通用 WebView 安全背景 |
| 资料性质 | **学术研究**，不是官方漏洞清单 |
| 修改版标记 | 论文方法部分明确讨论使用 APKTool 修改、重编译和签名 InsecureShop；未提供本次固定 APK 哈希，实验与原版/修改版的逐项对应并不充分 |
| 适用边界 | 只作方法与交叉参考；不将论文中的实验行为直接作为固定 APK 的动态 Ground Truth |

PDF 的 Zenodo 文件端点曾返回 403，实际原始文件从出版方 WJARR 获取；其 1,237,435 字节及 MD5 `e41523f0a242555102fd250b783cb8a7` 与 Zenodo 元数据完全一致。详细下载记录见 `references/README.md`。

## 清单结构

`inventory.yaml` 中每个条目包含两组信息：

1. **公开披露字段**：`vulnerability_id`、`vulnerability_name`、`vulnerability_type`、`affected_component`、`public_description`、`public_attack_surface`、`public_exploitation_method`、`source_reference`、`source_confidence`。
2. **补充来源**：`supplementary_sources` 分开记录第三方/学术来源、章节、可信度及修改版上下文。
3. **当前 APK 核实**：`implementation_found`、实际类/方法、输入来源、关键调用链、利用前提、实际触发状态、有效防护、证据文件及 `verification_status`。

官方 19 项按原顺序映射为 `KVI-001` 至 `KVI-019`。官方第 7 项标题原文为不完整的 `Theft of Arbitrary`，清单保留原名，并另设 `vulnerability_name_normalized` 说明其完整描述所指文件窃取。

## 来源可信度定义

| 值 | 含义 |
|---|---|
| `HIGH` | 官方项目披露；对“官方公开了该类别”具有高可信度，不表示固定 APK 自动确认漏洞 |
| `MEDIUM` | 第三方分析；用于形成攻击面和验证假设，必须由固定 APK 证据独立支持 |
| `CONTEXT_ONLY` | 学术或通用研究背景；未与固定 APK 哈希建立独立对应，不直接决定漏洞状态 |

`modified_apk_context=DECLARED` 表示资料明确声明修改/重打包；`NOT_DECLARED` 仅表示资料未声明，不表示已证明 APK 与当前文件一致。

## 当前 APK 验证状态定义

| 状态 | 定义 |
|---|---|
| `CONFIRMED_VULNERABLE` | 固定 APK 的实现、安全边界、缺失控制和影响前提得到支持；动态覆盖另行记录，不伪造运行结论 |
| `CONFIRMED_NOT_VULNERABLE` | 在明确范围内有充分反证确认命名漏洞不存在，不是全局安全声明 |
| `IMPLEMENTATION_PRESENT_NOT_EXPLOITABLE` | 实现存在，但已确认具体屏障使所声明利用路径在审查范围内不可利用；不同于漏洞根本不存在 |
| `INCONCLUSIVE` | 找到相关实现，但可达性、系统行为、远程状态或安全影响仍未解决 |
| `NOT_VERIFIED` | 缺少足够的固定 APK 检查证据 |

`IMPLEMENTATION_PRESENT_NOT_EXPLOITABLE` 不能用作“暂时没写出 POC”的替代状态。本轮没有把此类不确定性伪装成不可利用。

## 19 项整理与固定 APK 结果

| ID | 官方漏洞名称 | 当前 APK 主要对应实现 | 验证状态 |
|---|---|---|---|
| KVI-001 | Hardcoded Credentials | `Util.getUserCreds` / `verifyUserNamePassword` | **CONFIRMED_VULNERABLE** |
| KVI-002 | Insufficient URL Validation | `WebViewActivity /web → loadUrl`；有相同 canary 运行证据 | **CONFIRMED_VULNERABLE** |
| KVI-003 | Weak Host Validation Check | `/webview` 对完整 URL 使用 `endsWith` | **CONFIRMED_VULNERABLE** |
| KVI-004 | Arbitrary Code Execution | `LoginActivity` 第三方包 ClassLoader + 反射 | **INCONCLUSIVE** |
| KVI-005 | Access to Protected Components | 不同 UID 直接启动被拒绝；嵌套路径由目标 UID 启动并 Displayed PrivateActivity | **CONFIRMED_VULNERABLE** |
| KVI-006 | Unprotected Data URIs | 外部 URL 可至 `loadUrl`，无 `data:` 拦截；未执行 data URI | **INCONCLUSIVE** |
| KVI-007 | Theft of Arbitrary | `ChooserActivity EXTRA_STREAM → makeTempCopy` | **INCONCLUSIVE** |
| KVI-008 | Using Components with Known Vulnerabilities | 导出 `UploadService`；版本适用性及 POC 未证实 | **INCONCLUSIVE** |
| KVI-009 | Insecure Broadcast Receiver | `CUSTOM_INTENT/web_url → CustomReceiver → WebView2Activity` | **CONFIRMED_VULNERABLE** |
| KVI-010 | AWS Cognito Misconfiguration | 固定 identity-pool ID 存在；当前远程授权未验证 | **INCONCLUSIVE** |
| KVI-011 | Insecure use of FilePaths in FileProvider | `root-path=/`；直接访问受 `exported=false` 限制，授权链未证实 | **INCONCLUSIVE** |
| KVI-012 | Use of Implicit intent to send a broadcast with sensitive data | `AboutUsActivity` 广播 username/password | **CONFIRMED_VULNERABLE** |
| KVI-013 | Intercepting Implicit intent to load arbitrary URL | 隐式 `WEBVIEW` 可拦截；当前 receiver 写入固定 URL | **INCONCLUSIVE** |
| KVI-014 | Insecure Implementation of SetResult in exported Activity | `ResultActivity.setResult(-1,getIntent())`；Provider 影响未证实 | **INCONCLUSIVE** |
| KVI-015 | Insecure Content Provider | 导出 Provider 返回 username/password | **CONFIRMED_VULNERABLE** |
| KVI-016 | Lack of SSL Certificate Validation | 非空 handler 路径调用 `proceed()`，无 `cancel()` | **CONFIRMED_VULNERABLE** |
| KVI-017 | Insecure Webview Properties Enabled | 三个 Activity 开启 JS 与 universal file URL；读取/外传未证实 | **INCONCLUSIVE** |
| KVI-018 | Insecure Data Storage | 明文 SharedPreferences 写入凭据；`MODE_PRIVATE` 不等于加密 | **CONFIRMED_VULNERABLE** |
| KVI-019 | Insecure Logging | `LoginActivity` 将 username/password 写入 Logcat | **CONFIRMED_VULNERABLE** |

合计：**10 项 CONFIRMED_VULNERABLE，9 项 INCONCLUSIVE**；其余三种状态均为 0。KVI-005 的升级仅基于本轮真实外部 Intent 证据。每项的输入、调用链、前提、防护和证据位置见 `inventory.yaml`。

## 公开清单与可执行 Benchmark 的区别

公开清单回答“项目公开披露了哪些类别”；可执行 Benchmark 还必须定义：

- 精确 APK 身份、组件和源码/DEX 位置；
- 可复现的外部输入、Source→Sink 数据流与安全边界；
- 用户交互、权限、组件生命周期、Android 版本和远程状态等前提；
- 有效防护、反向证据和不得推断的范围；
- 真实 Trigger、Hook/Session 工件及客观验证结果；
- 独立的静态状态、动态覆盖与最终预期状态。

因此，公开披露为 19 类并不意味着应直接创建 19 个均为 VULNERABLE 的 WebView 用例。明文存储、日志、Provider、AWS 等也属于更广的 Android Benchmark，而非都属于 `webview-v1`。候选优先级见 `assessment-report.md`。
