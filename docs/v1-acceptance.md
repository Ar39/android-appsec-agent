# V1 最终交付与验收报告

日期：2026-12-29（Asia/Shanghai）

## 结论

**Planner/ASC/Frida/真实设备 WebView 闭环已通过；完整“用户自然语言 → Pi 自主调用工具”验收尚未通过。**

权威成功 run：`runs/run_20261228T160623Z_aead7ddf/`。其 31 项机器化工件检查全部 PASS（`evidence/acceptance-checks.json`），但检查 scope 明确为 `PLANNER_LIVE_DEVICE_NOT_PI_LLM_ACCEPTANCE`。

Pi 1.12.0 已真实启动并加载项目扩展；其自然语言请求在调用任何工具之前失败，因为唯一配置的 provider `tokensaver/deepseek-v4.1-flash` 无法连接：`getaddrinfo ENOTFOUND gz3.nbotu.com`。直连 DNS 复核失败，配置的 `127.0.0.1:7890` 代理也未运行。原始事件在 `runs/pi-acceptance.jsonl`。因此不能把 live harness 的设备成功写成“Pi 已自主完成自然语言测试”。

## 1. 实际实现的模块

- Pi Extension：`android_webview_test`，S0–S4/REPORT 状态机、超时、日志、有限一次进程重启重试、run 锁。
- Pi 原生 MCP 集成路径：生产代码通过 `ctx.executeTool()` 调用 ASC/Frida；没有第二个生产 MCP Client。
- ASC 静态分析：APK summary/hash/package、Manifest、WebView 类、8 组 API 引用、相关类源码、方法反汇编、调用图可用性记录。
- S2：从真实方法引用、Intent 来源和 Manifest 派生 DeepLink/受限 Intent probes；非导出无过滤器路径列入 skipped。
- Session/Trigger：ADB 发现、安装检查、设备互斥、Lease、fencing、续租/释放、URI/action/component 校验、进程 boot/start-time 身份。
- Frida 动态执行：Attach/Spawn 状态处理、审查模板 Hook、消息二次采集、进程状态、证据导出、Detach。
- S4 五态 Finding 和静态/动态证据指针；Markdown 报告；31 项真实 run 一致性检查。
- `android-webview` Skill、集成审计、架构/契约/工作流文档。

## 2. 未实现或未完成验证

- Pi LLM 自然语言自主调度：被模型端点网络阻塞，未完成验收。
- 自动续跑中断 run：V1 只识别 manifest 中断阶段并新建 run。
- 完整调用图：ASC 对目标方法稳定返回内部错误，工件标 UNAVAILABLE。
- 修复后的“Spawn 直接复用其原始 session”路径尚未在最终 run 覆盖；最终 run 使用真实 Attach。历史 run 已验证 Spawn/Resume 工具调用，也暴露了双 Attach 崩溃，故不能将新 Spawn 路径标 PASS。
- 任意 UI、复杂登录、多设备并行、任意 LLM Frida 脚本、MobSF、RAG 等明确不属于 V1，未实现。

## 3. 已接入并实际调用的 MCP 工具

ASC：`load_artifact`、`apk_get_summary`、`apk_get_manifest`、`apk_list_classes`、`apk_find_method_references`、`apk_get_class_source`、`apk_disassemble_method`、`apk_get_call_graph`（真实失败并记录）、`close_artifact`。

Frida：`list_devices`、`list_processes`、`attach_process`、`spawn_process`（历史 run）、`resume_process`（历史 run）、`hook_method`、`get_messages`、`get_status`（进程丢失 run）、`export_evidence_bundle`、`detach_session`。

Session/Trigger 是自研 CLI，不冒充 MCP。Frida MCP 的 ADB/UI/自定义脚本能力没有用于 V1 业务触发。

## 4. 真实设备测试结果

- 设备：`9B071FFBA005TL`，Pixel 4 XL，Android 13，USB Frida。
- APK：`InsecureShop.apk`，package `com.insecureshop`，SHA256 与 ASC summary 一致。
- 最终 run：S0、S1、S2、S3、S4、REPORT 全部 completed；3 probes，2 个 REACHED，1 个 NOT_REACHED，0 BLOCKED。
- 两个业务触发分别返回 ADB `Status: ok`：自定义 action + string extra，以及 Manifest 派生的 `insecureshop://` DeepLink。
- 捕获到真实 `hook_invocation`：两条 `WebView.loadUrl` canary、一条 `setWebViewClient(CustomWebViewClient)`；包含目标 Activity onCreate 的 Java 调用栈。
- 三个 Frida evidence bundle 均真实导出；Lease 续租并最终 released。
- 主机测试：7 个 Node + 9 个 Python，共 16 项通过；真实 run 另有 31 项一致性检查通过。两类测试严格区分。

## 5. 测试覆盖范围

覆盖 Manifest 可达的 WebView2Activity 自定义 Intent 和 WebViewActivity `/web` DeepLink；覆盖 loadUrl、WebViewClient 注册，以及安装 WebSettings/SSL Hook。SSL probe 在最终 run 未到达证书错误回调，probe 表中为 NOT_REACHED。

未覆盖：PrivateActivity 的外部路径（非导出）、复杂登录/UI、任意 Activity 启动的真实单独用例、WebView renderer 独立进程、反射/动态加载、完整 file:// 利用和其他漏洞类型。最终 run 无进程变化；历史 run 真实观察过 process-crashed、进程身份变化及 Planner 一次重试。

## 6. 已发现漏洞（最终 run）

1. `com.insecureshop.WebView2Activity`：不可信 Intent extra 驱动 `WebView.loadUrl`，动态捕获规范化后的 canary，VULNERABLE / HIGH / HIGH。
2. `com.insecureshop.WebViewActivity`：`insecureshop://.../web?url=...` 驱动 `loadUrl`，动态捕获完整 canary，VULNERABLE / HIGH / HIGH。
3. `com.insecureshop.util.CustomWebViewClient`：`onReceivedSslError` 无条件 `proceed`，且最终 run 动态确认 client 注册，VULNERABLE / HIGH / HIGH。最终 run 没有 SSL proceed 动态命中，报告没有声称存在该命中。

## 7. 未能确认的问题

三个 file URL 配置 Finding 均为 INCONCLUSIVE：PrivateActivity、WebView2Activity、WebViewActivity。V1 未证明攻击者可控 file:// 内容、跨域读取及数据流出，不能把危险配置直接升级为漏洞。`NOT_VULNERABLE=0`，因为没有足够反证；这不表示其他路径安全。

## 8. 当前架构限制

- Pi 自主能力依赖可用模型 provider，目前环境阻塞完整验收。
- live harness 仅为模型不可用时执行同一 Planner 的测试适配器，使用 Pi 自己的 MCP SDK，不属于生产第二 Agent 或生产 MCP Client。
- ASC 调用图缺陷限制调用关系完整性；直接引用和源码不能替代全图。
- Hook 仅在当前静态派生路径和主 package 进程， renderer 与未触发路径覆盖有限。
- 无命中只表示未观察到，不自动判安全；Finding 与 probe 的 NOT_REACHED 分开表达。

## 9. V1 是否达到验收标准

- **真实 Android WebView 技术闭环：达到（最终 run + 31 checks）。**
- **完整 V1 自然语言自主验收：未达到。** 阻塞项是模型 provider DNS/代理，影响 Pi 自动发起 `android_webview_test`，不影响已实测的 Planner/设备闭环。

解除阻塞后，从项目根目录执行 `npm run start`，再次输入自然语言测试请求，并检查 Pi session 中真实 `android_webview_test` 及其 nested ASC/Frida 调用，才能完成最后一项验收。
