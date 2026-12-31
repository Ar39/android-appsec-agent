# LLM 驱动的 Android AppSec Agent 架构

> 项目级约束：通用检测必须面向不同 Android 应用，而非依赖 InsecureShop 特定规则。见 [Cross-App Generalization Design Constraint](cross-app-generalization.md)。

```text
User → Pi Agent（唯一 Agent / 唯一模型入口）
         │
         ▼
android_webview_test
         │
         ├─ S0/S1：确定性 Executor → ASC MCP（真实 APK 事实）
         │
         ▼
LLM Planner（ctx.modelRegistry.complete）
  Source / Sink / 约束 / 可达性 / 攻击路径 / Probe Plan
         │
         ▼
Planning Schema + 权限边界 + 模板物化（不作漏洞判断）
         │
         ▼
Deterministic Executor → Frida MCP + Session/Trigger
         │
         ▼
Evidence Validator（客观事实与 evidence_catalog，不作漏洞判断）
         │
         ▼
LLM Finding Analyzer（攻击路径、影响、反证、缺失证据）
         │
         ├─ 必要时：最多一轮有目的的补充 Probe → Validator → 再次分析
         ▼
Findings + Report + 完整工件
```

## 职责边界

- **Planner（LLM）**：理解需求、Skill、ASC 证据，形成攻击面、攻击路径和补证策略。
- **Planning（代码）**：严格 JSON Schema、真实 method_id、Manifest scheme/action、模板参数、唯一 Canary、补充轮次；不判断漏洞。
- **Executor（代码）**：复用 ASC/Frida/Session/Lease/Artifact，不推断漏洞。
- **Evidence Validator（代码）**：验证安装、真实 invocation、方法/进程/Run/时间关联、严格 Canary、APK 身份、冲突和可追溯性。
- **Finding Analyzer（LLM）**：综合路径、影响、反证和未覆盖条件；只能引用 Validator catalog 中的 evidence_id。
- **Finding 输出约束（代码）**：拒绝伪造引用、无严格 Canary 的外部 URL 漏洞、无方法级/注册证据的 SSL 漏洞、无充分反证和覆盖的 NOT_VULNERABLE。

Pi 是唯一 Agent，没有第二个 Agent 或第二个生产 MCP Client。模型不能生成可执行 Shell/Frida 代码。
