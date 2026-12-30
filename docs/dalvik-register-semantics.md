# Final Dalvik Register Semantics Fix（2026-12-30）

## CODE FIX

PASS。`intent-redirection.js` 已删除宽泛 WRITE_OPCODES 正则，改为显式 `REGISTER_OPCODE_SEMANTICS` 和三态 `REGISTER_OVERWRITTEN / REGISTER_NOT_OVERWRITTEN / REGISTER_WRITE_UNKNOWN`。未修改 Evidence Validator、root invocation、Probe 状态模型、Planner、Provider 或 MCP。

## REGISTER SEMANTICS

- destination=first：move/move-object/move-wide/move-result/move-exception、const/const-string/const-class、new-instance/new-array、iget/sget/aget 系列、instance-of、array-length、cmp/cmpl/cmpg、算术/位运算/类型转换。
- 字段语义：iput/sput 的 field_value 与 object_reference，不把字段写入误算为 v0 目的寄存器覆盖。
- invoke/return/throw/monitor/if：不作为 destination-register 写入。
- check-cast：目的寄存器写入成立，但同引用类型精化保留对象身份，不破坏局部 Intent 数据流。
- 未知 opcode、异常寄存器或 operands：REGISTER_WRITE_UNKNOWN，关系为 INCONCLUSIVE。

## AUTOMATED TEST

实际执行 `npm test`、Python 测试、`npm run check`、`git diff --check`：

- Node：107 PASS / 0 FAIL / 0 SKIP。
- Python：17 PASS / 0 FAIL / 0 SKIP。
- 合计：124 PASS / 0 FAIL / 0 SKIP。
- 新增 5 组语义测试：真实覆盖、字段写入/调用不误判、未知指令、完整 Intent 流程、check-cast 同引用回归。
- 静态检查与 diff 检查：PASS。

## DEVICE REGRESSION

PASS。Run：`run_20261230T070429Z_62c48e85`，Pixel 4 XL `9B071FFBA005TL`，InsecureShop。

- 24 项工件检查 PASS。
- Intent extra_intent@76 → check-cast@84 → startActivity@92 保持 VERIFIED；check-cast 为同引用类型精化，不是新 Intent 对象。
- probe_001/002 完整 Canary MATCHED，Source/Sink 证据保留，缺真实 root context，full_path_reached=false。
- SSL probe 003 NOT_REACHED，静态确认逻辑未改变。
- 证据：`runs/run_20261230T070429Z_62c48e85/evidence/`、`runtime/frida/`、`report/report.md`。

## PRODUCTION E2E

BLOCKED / NOT RUN。已执行自然语言入口，`runs/pi-production-register-semantics.jsonl` 记录 `getaddrinfo ENOTFOUND gz3.nbotu.com`，无 Production S0–S4 run。未修改 Provider、模型或 Base URL，未把 Executor 当 Production。

## GIT

基线：`e9e3a1fe31c345e8b197f9225a77bc2b8b9bc0b2`。全部修改已 staged，但 `git commit -m "fix: model Dalvik register write semantics"` 因 `.git/index.lock` 权限被拒绝，本轮新 Commit SHA 与 Push 均为 **BLOCKED**，未形成可推送提交。可在可写 `.git` 的环境执行该 commit 命令和 `git push origin main`。

## REMAINING RISKS

当前语义表只覆盖局部 Intent 数据流所需 opcode；未知指令仍 fail-closed，不扩展为完整 Dalvik VM/CFG。真实 root invocation context 仍未由 Frida MCP 提供，Source→Sink 完整调用级关联不可用。Provider DNS 故障继续阻塞 Production E2E。
