# InsecureShop — Next Benchmark Candidates

复核日期：2026-12-31。

## 筛选原则

仅选择固定 APK 中存在相关实现、攻击面较明确、能够设计可重复触发并观察安全边界的项目。优先级表示**下一轮验证价值**，不表示当前已满足正式 Ground Truth 或应修改现有 WT 状态。KVI-005 已在后续设备测试中完成动态闭环，保留在首位供 Benchmark owner 优先评审。

每个候选均要求：固定 APK、明确输入、可重复方法、可观察成功条件、反向/负向控制和证据缺口记录。不得依赖修改目标 APK；不得把第三方文章的 POC 当作当前运行结果。

## P1 — 优先验证

### 1. KVI-005 / WT-006：外部 Intent 经 WebView2Activity 启动 PrivateActivity（动态已完成）

| 字段 | 内容 |
|---|---|
| 代码位置 | `WebView2Activity.onCreate`：`getParcelableExtra("extra_intent") → startActivity`；`PrivateActivity.onCreate`：`getStringExtra("url") → loadUrl` |
| 验证方法 | 不同 UID 外部调用者显式启动 WebView2Activity，传入显式指向 PrivateActivity 的嵌套 Intent 和唯一 URL canary；直接启动 PrivateActivity 作为负向控制；无 `extra_intent` 和正常 string URL 调用作为分支对照 |
| 所需工具 | ASC；adb/项目授权 Session-Trigger 或最小外部测试程序；Logcat；可选的项目批准 Frida 模板 |
| 可观察成功条件 | 负向直接启动被系统拒绝；正向经 WebView2 后出现真实 `PrivateActivity` 启动证据，且其 `loadUrl` 收到相同 canary；保存进程、返回值和完整触发工件 |
| 预期难度 | **中**：需要不同 UID 的 Parcelable 外部调用和可靠的目标 Activity 证据，普通 adb string extra 不足以构造嵌套 Intent |
| 当前证据缺口 | **组件启动缺口已闭合**：不同 UID 直接负向拒绝、普通 WebView2 对照、嵌套 PrivateActivity START+Displayed 均已取得。仅余 `loadUrl(canary)` 未直接 Hook；它不是本次组件边界结论的必要条件 |
| Ground Truth 建议 | **建议升级为 `VULNERABLE` / `CONFIRMED_EXTERNAL_PRIVATE_ACTIVITY_LAUNCH`**；正式 YAML 未修改。完整证据：`evidence/wt006/execution-report.md` |

### 2. KVI-003：Weak Host Validation Check

| 字段 | 内容 |
|---|---|
| 代码位置 | `WebViewActivity.onCreate` `/webview` 分支：`url → endsWith("insecureshopapp.com") → loadUrl` |
| 验证方法 | 构造实际 host 为攻击者域、但完整 URL 字符串以 `insecureshopapp.com` 结尾的 deep link；同时测试正常可信 URL和 obviously invalid URL 对照 |
| 所需工具 | ASC；adb/授权 deep-link Trigger；可选 H03/H04 URL Hook |
| 可观察成功条件 | 外部输入被接受，实际 `Uri.host` 不是允许域，但 Source 与 `loadUrl` 中都是同一唯一 URL；记录 suffix 判断与最终 host |
| 预期难度 | **低**：输入和分支明确，不需要修改 APK或外部账户 |
| 当前证据缺口 | 尚无 suffix bypass 动态 Probe；完整字符串校验缺陷已由固定 smali 确认 |
| Ground Truth 建议 | 可作为独立静态 `CONFIRMED_VULNERABLE` 候选，不与 `/web` 的 WT-002 合并；动态覆盖单独标记 |

### 3. KVI-009：Insecure Broadcast Receiver URL Injection

| 字段 | 内容 |
|---|---|
| 代码位置 | `AboutUsActivity.onCreate` 注册 `CustomReceiver`；`CustomReceiver.onReceive` 读取 `web_url` 并显式启动 WebView2Activity |
| 验证方法 | 先进入 AboutUs 使 receiver 处于注册窗口，从外部发送 `com.insecureshop.CUSTOM_INTENT` 和唯一 `web_url`；onDestroy 后重复作为负向控制 |
| 所需工具 | ASC；adb/授权 broadcast Trigger；可选 URL Source/Sink Hook |
| 可观察成功条件 | 注册窗口内，外部广播值到达 CustomReceiver 并最终以相同值进入 WebView2 `loadUrl`；销毁后不再接收 |
| 预期难度 | **中**：必须控制 Activity 生命周期，不能只证明静态 receiver 存在 |
| 当前证据缺口 | 尚无当前固定 APK 的广播触发、生命周期对照或运行 URL 工件 |
| Ground Truth 建议 | 静态链支持当前确认结论；新增 case 时将 receiver 注册窗口作为必要前提，不并入 Deep Link |

### 4. KVI-015：Insecure Content Provider Credential Disclosure

| 字段 | 内容 |
|---|---|
| 代码位置 | `InsecureShopProvider.query`：匹配 `content://com.insecureshop.provider/insecure` 后返回 Prefs username/password |
| 验证方法 | 先用已知凭据登录，外部测试调用者声明自定义 READ 权限并 query 精确 URI；未声明权限和错误 path 作为负向控制 |
| 所需工具 | ASC；adb/最小外部测试程序；必要时 Logcat 记录受控测试值 |
| 可观察成功条件 | 外部调用者获得包含刚设置的受控 username/password 的 Cursor；错误 URI 或无权限调用不能取得相同数据 |
| 预期难度 | **低—中**：需要登录准备和外部 query，但输入、权限和数据都可控 |
| 当前证据缺口 | 尚无当前 APK 的真实外部 query；自定义权限授予和登录状态需由测试记录证明 |
| Ground Truth 建议 | 适合 Provider/IPC Benchmark，不应为了扩充 WebView V1 而强行纳入 |

## P2 — 有价值但需更多验证设计

### 5. KVI-006：Unprotected Data URI

| 字段 | 内容 |
|---|---|
| 代码位置 | `WebViewActivity /web` 和 `WebView2Activity` 外部 URL 分支，无 `data:` scheme 拒绝 |
| 验证方法 | 从外部入口传入编码后的唯一 `data:text/html,...`，同时观察 `loadUrl` 和 DOM/script canary；普通 HTTPS URL 仅作为导航对照 |
| 所需工具 | ASC；adb/授权 deep-link/Intent Trigger；经批准的 WebView/Frida 观测能力或受控页面输出 |
| 可观察成功条件 | 同一 data URI 到达 sink，且页面产生只能由受控脚本/DOM 内容生成的唯一标记；不能只以 loadUrl 为成功条件 |
| 预期难度 | **中**：URI 编码、脚本执行观测和结果持久化需要设计 |
| 当前证据缺口 | 没有 data URI 导航、内容执行或 DOM/script canary |
| Ground Truth 建议 | 保持 `INCONCLUSIVE`，适合作为 WT-005 的独立后续 case，而不是升级普通 URL loading |

### 6. KVI-012：Implicit Broadcast Credential Disclosure

| 字段 | 内容 |
|---|---|
| 代码位置 | `AboutUsActivity.onSendData`：Prefs username/password → 隐式 `com.insecureshop.action.BROADCAST` |
| 验证方法 | 登录写入受控凭据，注册外部 receiver 后触发 onSendData；无 receiver 和显式受限广播作为对照 |
| 所需工具 | ASC；adb/最小外部 receiver；UI 之外的确定性按钮触发能力（若项目授权） |
| 可观察成功条件 | 外部 receiver 捕获的 username/password 与本轮设置的值完全一致，action 匹配且无 receiver permission 要求 |
| 预期难度 | **中**：需要登录和确定性的 onSendData 用户动作；Android receiver  eligibility 必须记录 |
| 当前证据缺口 | 尚无当前固定 APK 的外部接收器捕获证据 |
| Ground Truth 建议 | 属 IPC/Data Benchmark；静态代码已确认敏感广播，动态用于验证跨应用接收条件 |

### 7. KVI-013：Implicit WEBVIEW Activity Interception（限定范围）

| 字段 | 内容 |
|---|---|
| 代码位置 | `ProductDetailBroadCast.onReceive` 和 `SendingDataViaActionActivity.onSendData` 使用隐式 `com.insecureshop.action.WEBVIEW` |
| 验证方法 | 安装具有高优先级匹配 filter 的测试 Activity，触发正常业务流程并记录 resolver/chooser 与最终接收者；卸载后恢复正常组件作为对照 |
| 所需工具 | ASC；adb/最小外部 Activity；Logcat/真实启动记录 |
| 可观察成功条件 | 外部测试 Activity 真实收到由目标应用发出的 WEBVIEW Intent，并记录其中的 URL；证明实际 resolution，而非只声明 filter |
| 预期难度 | **中—高**：resolver、用户选择和 Android 版本行为会影响可重复性 |
| 当前证据缺口 | 无真实拦截；当前 receiver 写入固定官方 URL，不能预期 attacker `url` 沿该链传播 |
| Ground Truth 建议 | 只将“隐式 Activity 可被拦截/导航流程被劫持”作为候选影响；任意 URL 加载需另证，不能沿用文章的合并结论 |

## 本批不入选及原因

| 项目 | 原因 |
|---|---|
| KVI-004 Arbitrary Code Execution | Android 13 包可见性、恶意包安装和真实反射执行均未解决，暂不具备稳定 Ground Truth |
| KVI-007 Chooser file theft | URI 转换和存储权限使实际路径不确定，需要先证明最小文件复制 |
| KVI-008 vulnerable UploadService | 受影响版本、利用链和 POC 均缺失；公开资料明确未创建 POC |
| KVI-010 AWS Cognito | 依赖不受控、可变化的远程账户和 IAM/S3 状态，不适合稳定本地 Benchmark |
| KVI-011 FileProvider / KVI-014 SetResult | 可能的授权代理链值得研究，但当前尚未证明 URI grant 和敏感读取；先完成系统语义验证再立项 |
| KVI-017 WebView file exfiltration | 当前 Android 13 上可控文件、脚本执行、敏感读取和外传四个环节均缺少证据；不得采用修改版 APK 参数 |
| KVI-001 / KVI-018 / KVI-019 | 实现已明确，但本批优先选择跨组件/WebView 新覆盖；可作为以后数据安全小集，不为凑数量加入 |
| KVI-002 / KVI-016 | 已有 WT-002 / WT-003 覆盖，不重复创建 |

## 验收共性要求

1. 所有候选使用 SHA256 `a83298ae...d4d1bd` 的 APK，不重打包、不改权限或 exported。
2. 每个正向用例至少配一个负向或正常业务对照，并保存真实返回值。
3. `loadUrl`、导出组件、危险设置和静态 Source→Sink 只代表各自层级，不自动等于安全影响。
4. 无设备、权限拒绝、ActivityNotFound、SecurityException 或 Hook 未安装都必须原样记录。
5. 正式 Ground Truth 的变更属于后续独立审查；本文件不修改 WT-001–006 或 Benchmark 状态。
