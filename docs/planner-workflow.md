# LLM Planner 与 Finding Analyzer 工作流

## 模型调用

生产使用 Pi 当前模型：`ctx.modelRegistry.complete(ctx.model, context, options)`。`model-client.js` 设置超时/Abort、检查 stopReason、只接受单个 JSON 文档，并保存模型 ID、输入、输出、usage 和错误。没有模型或输出非法时安全失败，不回退到固定漏洞规则。

## S0–S2

1. S0/S1 由 Executor 获取 APK hash、包名、Manifest、ASC 引用、相关源码和反汇编。
2. `model-planner.js` 只发送有预算的按方法摘录、Manifest 片段、method_id 索引和模板摘要。
3. LLM 按 Skill 输出 `attack_surface,candidates,probes,uncovered_conditions`。
4. `planning.js` 校验 Schema、候选/证据引用、模板和触发权限；以 Manifest 重算可达性，生成唯一 Canary，展开 Hook。
5. 工件：`plans/model_planner_round_0.json`、`attack_surface.json`、`probe_plan.json`。

## S3–S4 与补充探测

1. Executor 执行合法 Probe，保存原始 Frida/ADB/进程证据。
2. Evidence Validator 写 `evidence/validation_round_N.json` 和 evidence catalog。
3. LLM Finding Analyzer 读取候选、计划、验证事实和冲突，输出 Finding 和可选 supplemental_probes。
4. 每个补充 Probe 必须说明 purpose、missing_evidence、success_meaning、failure_meaning；代码重新做同样校验。
5. 最多一轮补充（初始轮 + 一轮），最终轮禁止继续请求补充。
6. 最终 Finding 写 `findings/findings.json`，报告保留攻击路径、证据、反证、覆盖和 missing_evidence。

模型输出未通过 Schema、引用伪造 evidence_id 或与客观事实冲突时，不会成为确定漏洞。模型不可用为 BLOCKED；无效分析为 INCONCLUSIVE/failed-safe。
