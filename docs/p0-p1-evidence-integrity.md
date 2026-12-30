# P0/P1 Evidence Integrity 收尾修复（2026-12-30）

## 修复结果

### P0-1：root invocation 契约

`runtimeInvocationContext` 只读取真实 `root_invocation_id`，不再回退到局部 `invocation_id`。缺失时返回 INVOCATION_CONTEXT_UNAVAILABLE，不生成 root ID。精确值、上下文、静态数据流和 invocation 关联分别记录。

### P0-2：失败事件字段

统一内部 camelCase 到输出 snake_case 的序列化边界。成功和失败都保留 Source/Sink event IDs、参数值、association_reason、validation_failure_reason；无候选时为 null，不再丢失已选择证据。

### P1-1：路径覆盖

覆盖拆分为 source_reached、sink_reached、full_path_reached。Source/Sink 类型只有真实关联 CONFIRMED 才算 full path；其他 Probe 按 required target methods 判断。target_path_reached 仅作兼容别名，报告优先使用 coverage.full_path_reached。

### P1-2：多 Probe 动态聚合

每个 Finding 保存 probe_dynamic_status 明细。聚合规则：全部 REACHED→REACHED；部分到达→PARTIAL_REACHED；全部阻断→BLOCKED；部分阻断→PARTIAL_BLOCKED；其余→NOT_REACHED/NOT_RUN。BLOCKED 不再覆盖其他 Probe 的有效证据，也不据此直接升级 Finding。

### P1-3：Intent 局部寄存器边界

保留局部 DEX 分析，新增覆盖写入和非 Null Guard 分支检查。覆盖写入返回 REGISTER_OVERWRITTEN，异常分支返回 CONTROL_FLOW_UNKNOWN，缺 startActivity 返回 START_ACTIVITY_NOT_FOUND；均为 INCONCLUSIVE。InsecureShop 连续 extra_intent 路径仍 VERIFIED。

### P2：文档

`real-run-evidence-remediation.md` 更新为真实提交 `0e4e6de80edf02db44728b19b35199cff8e7754f`；`final-targeted-remediation.md` 更新为 `95eaa3c3892a43660efd07c4b797fb46a724e03a` 及后续 `0e4e6de...`，删除过时的 index.lock 阻塞描述。

## 自动化测试

实际执行 `npm test`、`npm run check`、`git diff --check`：

- Node：94 PASS / 0 FAIL / 0 SKIP。
- Python：17 PASS / 0 FAIL / 0 SKIP。
- 合计：111 PASS / 0 FAIL / 0 SKIP。
- 新增 9 项 P0/P1 专项测试，覆盖 root ID、失败字段、覆盖组合、多 Probe 聚合和 Intent 寄存器边界。

## 真机回归

- APK：InsecureShop / com.insecureshop（同一目标）。
- 设备：Pixel 4 XL，9B071FFBA005TL。
- Run：`run_20261230T035750Z_932d8ddf`。
- 工件检查：24 PASS / 0 FAIL。
- probe_001/002：Trigger 成功、Hook installed、Canary MATCHED、Source/Sink 均到达，但 full_path_reached=false（缺真实 root context）。
- probe_003：Hook installed、Trigger 成功、SSL callback NOT_REACHED；没有因此否定静态证据。
- Intent redirection：extra_intent@76 → startActivity@92，evidence_status=VERIFIED，target_component 未证明。
- Universal Access From File URLs：静态引用仍存在，未把危险配置直接判为漏洞。
- Lease 正常释放，证据：`runs/run_20261230T035750Z_932d8ddf/evidence/`、`runtime/frida/`、`report/report.md`。

## Pi Production E2E

**BLOCKED / NOT RUN。** 已执行自然语言入口，日志 `runs/pi-production-p0p1.jsonl`。Provider 在首次请求连续重试失败：`getaddrinfo ENOTFOUND gz3.nbotu.com`，没有生成 Production run，没有 S0–S4 完成证据。真机 Executor PASS 不替代 Production E2E。

## 遗留风险

真实 root invocation context 仍未由当前 Frida MCP 提供，Source→Sink 完整调用级关联保持不可用。Intent redirection 的目标组件可控性未证明。Production 模型 Provider DNS 故障仍阻塞自然语言闭环。

## Git

基线：`0e4e6de80edf02db44728b19b35199cff8e7754f`。全部修改已 staged，但 `git commit -m "fix: preserve invocation and probe evidence integrity"` 因 `.git/index.lock` 权限被拒绝，本轮新 Commit SHA 为 **BLOCKED**，工作区不是干净状态。可在可写 `.git` 的环境执行同一提交命令。
