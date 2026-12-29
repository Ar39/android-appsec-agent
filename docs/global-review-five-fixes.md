# Global Review 五项问题统一修复（2026-12-29）

## 当前代码复核

没有按旧代码片段假设问题原样存在：loadUrl 已有严格 Canary 基础、MCP 已有部分别名解析、run-pi 已无 exec；本次补齐了 URL 来源状态、Activity 三态、SSL 指令级控制流、独立临时配置保留、MCP 初始化等待与诊断。回归中还修复了前导 `-` Lease token 的 argparse 问题、blockedProbe 的 store 异常和 fixture 全阻塞状态误报。

## 1. 修复矩阵

| 问题 | 修复状态 | 测试状态 | 证据 |
|---|---|---|---|
| 普通 loadUrl 误判 | PASS | PASS | 精确 Canary、来源/关联状态、普通/未知来源/缺失/不匹配单测；真实 run probe_001 MATCHED、probe_002 MISMATCHED |
| Activity 外部可达性 | PASS | PASS | targetSdk/exported/权限/信息缺失单测；真实 run 分离 externally_reachable/test_triggerable/triggered |
| SSL 静态误报 | PASS | PASS | ASC 指令级六种以上状态、条件/无条件/cancel/mixed/unknown 单测；真实 CustomWebViewClient 为 UNCONDITIONAL_PROCEED |
| run-pi.sh 清理 | PASS | PASS | 正常/Pi/Node 异常、Ctrl+C、TERM、连续两次、退出码、预存配置 6 项测试；独立 mktemp 目录无残留 |
| Frida MCP 前缀 | PASS | 别名/诊断 PASS；Production 实际调用 BLOCKED | `frida`/`frida-mobile-mcp` 单测；Production ASC25/Frida71 注册 PASS；模型 DNS 阻止实际 prompt 调用 |

第五项没有用 Harness 代替 Production：注册/解析已经由真实 Pi 验证，实际 ASC/Frida prompt 调用仍 UNVERIFIED/BLOCKED。

## 2. 代码变更

- `planning.js`：Manifest 规则、三态 reachability/triggerability、权限与 UNKNOWN。
- `evidence-validator.js`：URL 证据状态、三态事实、严格参数/返回值 Canary、冲突。
- `finding-analyzer.js`：URL 必须来源+关联+Canary；SSL 必须无条件 proceed 控制流+注册；权限前提。
- `static-analysis.js`：ASC 指令级 SSL 分析和缺失 callback 处理。
- `ssl-control-flow.js`：新增保守分类器；handler null guard 与证书条件区分。
- `mcp.js`：统一别名解析、必需工具诊断、pending namespace 等待、危险短名拦截。
- `index.js`：Production 初始化诊断和别名无关的安全边界。
- `planner.js`：运行前 MCP 兼容性检查。
- `session-runner.js`、`dynamic.js`：前导 dash token 和异常路径修复。
- `src/android_appsec/cli.py`：只有真实 am 成功才 triggered=true。
- `run-pi.sh`：独立临时目录、父 Shell PID 管理、INT/TERM/EXIT 统一幂等清理。
- `executor-fixture-live.mjs`：全阻塞不再误写 completed。
- `skills/android-webview/SKILL.md`：SSL 控制流状态方法论。
- 测试：`contracts.test.js`、`model-architecture.test.js`、`ssl-control-flow.test.js`、`mcp-compatibility.test.js`、`test_adb.py`、`test_run_pi.py`、`fixtures.js`。

没有引入新依赖；本轮没有修改 MCP 配置或上游 MCP 源码。H05 已包含只读 proceed/cancel/callback，故无需改变模板行为。

## 3. 数据变化

- `reachability`: component/status/externally_reachable/test_triggerable/triggered/reachability_evidence/trigger_evidence/limitations。
- `url_evidence_states`: URL_LOAD_OBSERVED、UNTRUSTED_URL_SOURCE_IDENTIFIED、URL_SOURCE_TO_LOAD_CONFIRMED、CANARY_MATCHED、ATTACK_PATH_UNCONFIRMED。
- `ssl_control_flow`: UNCONDITIONAL_PROCEED、CONDITIONAL_PROCEED、CONDITIONAL_CANCEL、CANCEL_ONLY、MIXED_HANDLING、CONTROL_FLOW_UNKNOWN、CALLBACK_NOT_FOUND。
- `mcp-compatibility`: configured/registered/available_tools/resolved_required_tools/missing_tools/status。
- 临时 Pi Agent 目录变为每次运行唯一的 `run.XXXXXXXX`，父目录和预存配置不删除。

## 4. 测试结果

- **单元/契约/模型测试：56 PASS**（40 Node、16 Python），无跳过、无失败。
- **静态检查：PASS**，`npm run check`。
- **MCP 兼容性：PASS**，别名、缺失工具、危险别名、Production 实际注册。
- **Harness：PASS（ASC/Frida）**，`run_20261229T082524Z_1f5b2ffe` 完成 S0/S1，SSL 分类真实生成；S2 因无模型 BLOCKED。
- **真实 Android Executor：PASS（13 项检查）**，`run_20261229T082940Z_7803364c`。
- **Pi Production 注册/解析：PASS**，`runs/pi-production-mcp-compatibility.json`。
- **Pi Production 自然语言及实际 MCP 调用：BLOCKED**，`runs/pi-production-five-fixes.jsonl` 为 provider `ENOTFOUND gz3.nbotu.com`；未执行成功，不写 PASS。
- **完整真实 LLM 闭环：BLOCKED**，模型服务不可用。

## 5. 真实设备证据

`run_20261229T082940Z_7803364c`：

- probe_001： externally_reachable=true、test_triggerable=true、triggered=true；严格 CANARY_MATCHED 和 URL_SOURCE_TO_LOAD_CONFIRMED。
- probe_002：三个状态分别为 true/true/true，但 Canary MISMATCHED、ATTACK_PATH_UNCONFIRMED，证明触发成功不等于攻击路径成立。
- probe_003：Hook 安装成功、触发成功，但 SSL target_path_reached=false；没有据此声称安全。
- Lease 正常续租/释放，真实 Executor 13 项工件检查 PASS。

## 6. 回归结论

原有 WebView Executor/ASC/Frida/Session/Lease 能力正常。普通 loadUrl、无来源、缺失或不匹配 Canary 不会被确认漏洞；条件 SSL 不再按“没有 cancel”误报；ADB 可触发不再改变外部可达性。没有发现由本次修改引入的新确定误报，但真实模型闭环、Production 实际调用和更多 APK/SSL 变体仍需下一轮验证。

可以进入下一轮真实 APK 验证；完成该验证前，不声明整个项目 Global Acceptance 全部通过。

## 7. Git 提交

**已实际提交并推送：** `2ab610442901dce4f146039c5cb8296f75f39d6f`（`fix: address global review webview findings`）。该提交包含本文件上述 56 项自动化测试和 13 项真实 Executor 检查时的代码。后续 Source→Sink、DEX CFG、MCP configured 补充修复见 `docs/global-review-supplemental-fixes.md`。
