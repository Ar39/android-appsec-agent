# Evidence Integrity Boundary Fix（2026-12-30）

## 修改与根因

### P0：Intent 条件跳转与 Null Guard

`intent-redirection.js` 原来只识别 if-eqz/if-nez/goto/switch，可能忽略其他 Dalvik 条件族。现增加 if-eq/ne/lt/ge/gt/le 与全部 *z 条件、分支目标 code-unit→byte 换算、目标存在性、局部路径是否到达 startActivity、寄存器覆盖和 Null Guard 方向检查。只覆盖当前局部证据链，不引入完整 CFG。

结果：正常连续路径及非 null 路径 startActivity 可 VERIFIED；分支绕过、方向不明、目标无法解析、覆盖写入和不支持控制流均 INCONCLUSIVE。

### P1：执行状态与覆盖状态

`finding-analyzer.js` 将 execution_status（NOT_RUN/COMPLETED/BLOCKED/FAILED）与 coverage_status（NOT_REACHED/SOURCE_REACHED/SINK_REACHED/FULL_PATH_REACHED，以及 SOURCE_AND_SINK_REACHED 明细）分离。FULL_PATH_REACHED+BLOCKED 以 PARTIAL_REACHED 保留有效证据，同时保留 BLOCKED。`probe_dynamic_status` 保存每个 Probe 的独立状态，报告同时展示 coverage/execution。

### P1：root_method_signature

`evidence-validator.js` 不再用普通 method_signature 回退根签名。root_invocation_id 和 root_method_signature 都真实存在时才允许调用级关联，普通 Hook 方法签名仅作为局部信息。

### P2：文档

`p0-p1-evidence-integrity.md` 已更新为实际提交 `bfe444b5c86e9b86232fb2cc4c60a3976736054f`，不再保留过时的 index.lock 阻塞。本文记录本轮独立修改与测试，未将历史结果当成本轮结果。

## 自动化测试

- Node：102 PASS / 0 FAIL / 0 SKIP。
- Python：17 PASS / 0 FAIL / 0 SKIP。
- 合计：119 PASS / 0 FAIL / 0 SKIP。
- 新增 8 项边界测试：全部条件族、Null Guard 方向、目标解析、寄存器覆盖、执行/覆盖独立状态、多 Probe 组合和根签名独立性。
- `npm run check`、`git diff --check`：PASS。

## 真机回归

- APK：InsecureShop / com.insecureshop。
- 设备：Pixel 4 XL `9B071FFBA005TL`。
- Run：`run_20261230T060902Z_0e27cdc4`。
- 工件检查：24 PASS / 0 FAIL。
- probe_001/002：完整 Canary MATCHED，Source/Sink 事件和参数保留；缺真实 root context，full_path_reached=false。
- probe_003：动态 SSL callback NOT_REACHED，未否定静态证据。
- Intent redirection：extra_intent@76 → startActivity@92，v0，null_guard@88，evidence_status=VERIFIED。
- Universal Access From File URLs 仅保留配置证据，不直接判漏洞。
- Lease release 成功。证据：`runs/run_20261230T060902Z_0e27cdc4/evidence/`、`runtime/frida/`、`report/report.md`。

## Pi Production E2E

**BLOCKED / NOT RUN。** 已执行自然语言入口，但 Provider 在首次请求阶段失败：`getaddrinfo ENOTFOUND gz3.nbotu.com`。日志 `runs/pi-production-evidence-boundary.jsonl`，没有 Production S0–S4 run。未更换模型或 Base URL，真机 Executor 结果未冒充 Production E2E。

## 剩余风险

真实 root invocation context 仍未由当前 Frida MCP 提供，Source→Sink 完整调用级关联保持不可用。Intent redirection 的目标组件可控性未证明。Provider DNS 故障继续阻塞 Production E2E。

## Git

基线：`bfe444b5c86e9b86232fb2cc4c60a3976736054f`。全部修改已 staged，但 `git commit -m "fix: enforce evidence boundary semantics"` 因 `.git/index.lock` 权限被拒绝，本轮新 Commit SHA 为 **BLOCKED**，工作区不是干净状态。可在可写 `.git` 的环境执行同一提交命令。
