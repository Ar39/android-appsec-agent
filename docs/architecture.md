# 架构

```text
User → Pi Agent → android_webview_test (Planner Extension)
                         ├─ Pi native MCP → ASC (APK/Manifest/DEX/source/references)
                         ├─ Pi native MCP → Frida (attach/hooks/messages/evidence)
                         └─ Session/Trigger (Python: device lock/lease/limited ADB)
                                      ↓
                              runs/<run_id> artifacts
                                      ↓
                         Evidence Validator → Findings → Report
```

Pi 是唯一 Agent。没有多 Agent、第二个生产 MCP Client、第三方执行引擎或 fork 的 MCP。ASC 与 Frida 保持原职责；Python 不做漏洞分析或 Hook。模型只直接看到 Planner 工具，MCP 以 codemode exposure 供 Planner 原生嵌套调用。

核心文件：

- `extensions/android-appsec/index.js`：工具注册与危险操作边界。
- `planner.js`：S0–S4 状态机和报告。
- `static-analysis.js`、`planning.js`、`dynamic.js`、`validation.js`：各阶段实现。
- `mcp.js`：Pi 原生工具调用、超时、原始工件。
- `src/android_appsec/`：Lease、ADB 受限操作、进程身份。
- `skills/android-webview/SKILL.md`：安全规则和证据判定。
- `runs/<run_id>/`：不可变历史 run（仅当前 run 的状态文件会更新）。
