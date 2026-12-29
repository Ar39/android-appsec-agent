# Global Review 补充修复交付（2026-12-29）

## A. 修改摘要

### 1. URL Source→Sink 严格关联

- **原始缺陷**：Sink loadUrl 的精确 Canary 和独立 Source 命中可能被当成数据流，缺少真实调用链。
- **修改文件**：`evidence-validator.js`、`planning.js`、`finding-analyzer.js`、`model-planner.js`、`static-analysis.js`、`dynamic.js`、`schemas/planner-output.schema.json`、`hook-templates.json`、`webview-client.js`（新增）、Executor fixture 和测试。
- **修复**：Probe 可同时包含 H04 Source 与 H03 Sink；Source/Sink 静态 refs 必须定位真实 Intent/Uri/Bundle 和 load 调用，并共享业务方法。动态关联要求同 run/device/process/thread、Source 先于 Sink、精确参数、共同业务调用帧。
- **修复后行为**：关联字段包含 invocation/source/sink/canary IDs、参数 SHA256 和 call_chain。固定 URL、其他 WebView、不同 run/process/invocation、缺失或不完整证据均不能 VULNERABLE。

### 2. SSL 真控制流与精确注册

- **原始缺陷**：按分支数量/寄存器猜测，无法解析目标块和所有路径；注册只匹配 setWebViewClient 文本。
- **修改文件**：`ssl-control-flow.js`、`static-analysis.js`、`finding-analyzer.js`、`webview-client.js`、SSL 测试。
- **修复**：解析 DEX 分支偏移，建立基本块和入口到 Sink 的路径；按路径结果分类，记录未解析谓词。注册使用 new-instance、构造、setWebViewClient 的寄存器关系及动态精确类名。
- **修复后行为**：分支汇合都 proceed 与条件 proceed/cancel 可区分；目标失败、循环/不完整输出为 CONTROL_FLOW_UNKNOWN；错误 client 或未知谓词只能 INCONCLUSIVE。

### 3. MCP configured 真实状态

- **原始缺陷**：configured 固定 true。
- **修改文件**：`mcp.js`、`index.js`、`planner.js`、`mcp-compatibility.test.js`。
- **修复**：读取用户/项目 mcp.json 并合并 enabled/command/url；分别计算 configured、registered、resolved、available、reasons、suggestions 和 actual_call_status。多个别名候选明确报歧义。
- **修复后行为**：无配置、未注册、未解析、不可用互相独立；available 不代表真实调用成功。

### 4. 文档与 Git 状态

- 已将 `global-review-five-fixes.md` 更新为真实提交 `2ab610442901dce4f146039c5cb8296f75f39d6f`。
- 已将 `llm-refactor-delivery.md` 更新为真实历史 `9e8b8cee...` 和 `2ab6104...`。
- 本地测试、Harness、Production 注册/解析、Production 模型调用和真实 Android Executor 分开记录；未执行项标 NOT_RUN/BLOCKED。

## B. 测试结果

实际执行：

```bash
npm test
npm run check
python3 scripts/verify_executor_run.py runs/run_20261229T093459Z_798aaf2e
```

- Node：**59 PASS / 0 FAIL / 0 SKIP**。
- Python：**16 PASS / 0 FAIL / 0 SKIP**。
- 合计：**75 PASS / 0 FAIL / 0 SKIP**。
- 静态检查与 `git diff --check`：PASS。
- 真实 Executor 工件检查：**15 PASS / 0 FAIL**。

## C. 安全边界

可以证明的数据流：真实 ASC Source/Sink 调用位置 + 同 run/device/process/thread 的 Source/Sink invocation + 完整唯一 Canary + 时间顺序 + 共同业务调用帧。不能证明时一律 INCONCLUSIVE，不以 LLM 声明替代。

可以可靠分类的 SSL：无分支 proceed/cancel、解析完整的条件 proceed/cancel、分支汇合、多 proceed、proceed/cancel 不同路径。分支目标失败、循环/不完整 DEX 为 UNKNOWN；辅助谓词行为未知或 client 注册不精确时，不确认高风险漏洞。

MCP available 仅表示配置、注册和解析条件具备，不是连接调用成功证明。

## D. 真实环境验证

| 层级 | 结果 | 证据 |
|---|---|---|
| Harness ASC/静态分析 | PASS（S0/S1）；S2 BLOCKED | `run_20261229T093256Z_913aa92b`；真实 Source refs、SSL CFG、精确 client 注册 |
| Harness Frida/真实 Android Executor | PASS（15 检查） | `run_20261229T093459Z_798aaf2e` |
| Pi Production MCP 配置/注册/解析 | PASS | `runs/pi-production-mcp-compatibility.json`；ASC/Frida 四维状态均 true |
| Pi Production 实际模型调用 | BLOCKED | `runs/pi-production-supplemental-fixes.jsonl`；provider DNS `ENOTFOUND gz3.nbotu.com` |
| 完整自然语言 LLM 闭环 | BLOCKED / NOT_RUN | 无成功模型调用，不宣称完成 |

真实 probe_001 的 Source 为 Uri query，Sink 为 loadUrl，参数摘要一致，共同 `WebViewActivity.onCreate` 调用帧，关联 CONFIRMED。probe_002 的 Bundle Source 虽命中，但 Sink 参数规范化，仍 ATTACK_PATH_UNCONFIRMED。SSL probe 未到达，不判安全。

## E. Git 提交与 Push

基线：`2ab610442901dce4f146039c5cb8296f75f39d6f`。本轮全部修改已 staged，但 `git commit -m "fix: tighten webview evidence and MCP diagnostics"` 因 `.git/index.lock` 权限被拒绝，故没有本轮新 Commit SHA，也未执行 Push（**BLOCKED**）。需要在可写 `.git` 的环境执行该 commit 命令和 `git push origin main`。
