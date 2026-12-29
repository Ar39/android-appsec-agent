# 大模型驱动架构改造交付（2026-12-29）

> Codex 完成实际开发、测试与本文记录。本文不是 Global Acceptance Review，也不代表最终验收通过；最终独立验收由 ChatGPT 另行执行。

## 1. 改造前后差异

**改造前**：`planning.js` 通过固定 API/源码字符串生成计划，`validation.js` 直接决定漏洞状态，Skill 主要是知识说明，模板为扁平方法集合。

**改造后**：Pi 当前模型负责攻击面、Source→Sink 路径、Probe 策略、补充探测和 Finding 推理；代码只负责 Schema/权限、真实执行、状态、客观证据验证与输出底线。Executor、Lease、Session/Trigger、Artifact Store 保留复用。

## 2. 修改文件

- 核心：`planner.js`、`planning.js`、`static-analysis.js`、`dynamic.js`、`validation.js`、`mcp.js`、`report.js`、`index.js`。
- 新增模型/分析：`model-client.js`、`model-planner.js`、`finding-analyzer.js`、`evidence-validator.js`。
- 协议：`schemas/planner-output.schema.json`、`finding-analysis.schema.json`、`hook-templates.schema.json`、`schema.js`、`template-registry.js`。
- 模板/Skill：`hook-templates.json`、`skills/android-webview/SKILL.md`。
- 集成：`scripts/run-pi.sh`、`insecureshop-live.mjs`、`insecureshop_live.py`、`.pi/mcp.json`；新增 `executor-fixture-live.mjs`。
- 测试：重构 `contracts.test.js`，新增 `fixtures.js`、`model-architecture.test.js`、`test_run_pi.py`、`verify_executor_run.py`。
- 文档：本文件及架构审计、Planner、Hook 清单、Artifact/集成说明。

## 3. Planner 大模型决策流程

生产调用 `ctx.modelRegistry.complete(ctx.model, ...)`，不是离线固定 Planner：

1. Executor 获取 ASC 真实事实。
2. 模型读取 Skill、有限的按方法源码/反汇编摘录、Manifest 和 method_id。
3. 模型输出候选攻击路径和 Probe JSON；Planning 严格校验并物化。
4. Executor 执行，Validator 产出客观事实和 evidence_catalog。
5. 模型 Finding Analyzer 分析安全影响、反证和缺失证据。
6. 必要时最多一轮补充 Probe，随后最终模型分析。

每次模型调用保存输入/输出、provider/model、stopReason 和错误。无模型或非法 JSON 安全失败，不回退到旧规则。

## 4. Skill 改造

现有 `skills/android-webview/SKILL.md` 被直接改造为方法论：静态检查、Source/Sink/约束/前提、Manifest 与 ADB 分离、H01–H08 选择、严格 Canary、证据分层、补证目的和五态结论。它不代替 Executor/Validator 代码。

## 5. Hook Template 覆盖

统一八字段以上规范和参数 Schema；全部只读，禁止任意脚本与 SSL bypass。逐项状态见 `docs/hook-template-inventory.md`。H03 loadUrl 和 H06 setWebViewClient 有真实 invocation；H01/H05 部分为安装或历史 callback；H02/H04/H08 等未验证项明确标 UNVERIFIED。

## 6. Finding Analyzer Schema

- 输入：APK/hash/device、模型候选攻击面、Source/Sink/attack_path/preconditions、Manifest 可达性、Probe Plan、动态结果、Validator facts/conflicts、evidence_catalog、未覆盖条件。
- 输出：`findings + supplemental_probes + analysis_limitations`。
- 每个 Finding：candidate ID、类型、标题、severity/confidence、组件、描述、攻击路径、五态状态、静态/动态/反证、覆盖条件、验证步骤、限制和 missing_evidence。
- Schema：`extensions/android-appsec/schemas/finding-analysis.schema.json`；Planner Schema 同目录。

代码将 evidence_id 解析为真实 artifact_path/pointer，拒绝伪造引用。VULNERABLE 的外部 URL 必须有严格 Canary；SSL 必须有准确 proceed 方法与注册证据；NOT_VULNERABLE 必须有反证和完整覆盖。

## 7. Evidence Validator 职责与规则

只输出事实，不判断漏洞：

- ASC package/hash 必须匹配 run target。
- 必需 Hook 必须返回 active；hook_status 不是 invocation。
- invocation 必须在计划方法内，script_id 匹配安装，时间位于 Probe 执行窗口。
- Frida PID 必须匹配 `/proc` 中目标 package 的 boot/start_ticks/cmdline 身份，run_id 必须一致。
- Trigger 成功与 Manifest 外部可达分别记录。
- Canary 必须完整字符串精确匹配 run/probe/nonce；普通、部分、规范化或不存在的 Canary 均不通过。
- 输出动态/静态/执行/反证 evidence catalog、冲突和未覆盖；不根据空命中判安全。

## 8. 自动化测试

**36 项 PASS**（24 个 Node、12 个 Python），包括：真实模型调用入口（测试替身）、无效模型输出、攻击路径/模板选择、补充探测、八模板 Schema、严格 Canary、普通 loadUrl、无 Canary、安装与命中、进程/Run/时间冲突、SSL 强弱证据、设备 BLOCKED、未触发、反证覆盖、伪造 evidence_id、MCP 映射，以及 run-pi 正常/错误/信号清理。

另有真实 Executor run 的 **13 项工件检查 PASS**。这些测试不替代独立 Global Acceptance Review。

## 9. 真实设备与 Pi 测试分层

| 层级 | 结果 | 证据/原因 |
|---|---|---|
| 自动化 Harness/单元 | PASS（36） | `npm test` |
| Pi Extension 启动 | PASS | `npm run start -- --list-models` 成功加载，无扩展错误 |
| 当前架构真实 ASC/ADB | S0/S1 PASS，S2 BLOCKED | `run_20261229T054638Z_9b6fb317`；Harness 无真实模型，按设计停止 |
| 真实 Android Executor | PASS（13 检查） | `run_20261229T055046Z_c7102453`；H03 MATCHED/MISMATCHED 与 H05 NOT_REACHED |
| 真实 LLM Planner/Finding | BLOCKED | `getaddrinfo ENOTFOUND gz3.nbotu.com`，未进行真实模型分析 |
| Pi 自然语言自主调度 | BLOCKED | `runs/pi-llm-refactor-acceptance.jsonl`，三次连接失败，无工具调用 |
| 完整 LLM + Executor 闭环 | BLOCKED | 不能由 Executor fixture 或模型替身代替 |

真实 fixture 没有 Finding，也没有据此宣称漏洞或安全。WebViewActivity 完整 Canary MATCHED；WebView2Activity 规范化后 MISMATCHED；SSL 未到达。临时 provider 凭据在自然语言命令退出后仅剩 settings.json，清理修复生效。

## 10. 尚未完成与限制

- 真实模型服务和自然语言闭环仍被网络阻塞，是当前最主要未完成项。
- 补充探测已由单元测试验证，尚未经真实模型/设备闭环验证。
- H02/H04/H07/H08 多数方法、H03 postUrl/loadDataWithBaseURL、H06 WebChromeClient 未做设备验证。
- ASC `apk_get_call_graph` 仍有上游内部错误；只记录限制。
- Validator 默认 `coverage_complete=false`，不会轻易允许 NOT_VULNERABLE。
- 当前 fixture 不是漏洞结论；历史漏洞 run 也不能代替新 LLM Finding Analyzer 验收。

## 11. Git commit

**实际 Git 历史：** LLM 架构改造已提交为 `9e8b8cee3aa2b087836c87c957bc8ab0c4f7ad7e`（`refactor: move appsec planning and findings to LLM`），后续 Global Review 修复已提交并推送为 `2ab610442901dce4f146039c5cb8296f75f39d6f`。本文件中的 36 项测试记录对应该阶段；最新补充修复的测试与 Git 状态见 `docs/global-review-supplemental-fixes.md`。
