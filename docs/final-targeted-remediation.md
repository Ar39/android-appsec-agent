# Final Targeted Remediation（2026-12-29）

## 1. Source→Sink 真实调用实例

**原问题**：共同业务方法名和事后 Hash 不能证明两个事件属于同一次调用。

**实现**：`evidence-validator.js` 仅接受运行时 `invocation_context.root_invocation_id` 与根方法签名。嵌套事件可共享 root；不同 root、递归、重复调用、不同线程/进程、Canary 不一致、Source 晚于 Sink、缺上下文均拒绝。删除事后生成 invocation_id 的逻辑，Hash 只用于参数摘要。

**测试**：12 项 Source/Sink 专项测试，覆盖同调用、独立/重复/递归调用、线程/进程、Canary、逆序和缺上下文。

**剩余限制**：当前 Frida MCP 的 Java `hook_method` 在原方法返回后才发送消息，没有业务方法 enter/exit 或 root invocation context。因此真实设备只能返回 INVOCATION_CONTEXT_UNAVAILABLE / INCONCLUSIVE，不能伪造确认。

## 2. SSL CFG

- Null Guard 同时检查 `if-eqz/if-nez`、TRUE/FALSE 路径和 handler null/non-null 状态；handler==null proceed 不再判 UNCONDITIONAL_PROCEED。
- 支持 `goto`、`goto/16`、`goto/32`、正负跳转和不完整 CFG 降级。
- 实测 ASC `if-eqz +005h` 从 offset 0 到 return offset 10，确认 ASC offset 为 byte、DEX operand 为 code unit，默认换算 ×2；可用 offsetUnit=code_unit 显式覆盖，未知单位失败关闭。
- 测试覆盖 Null Guard 方向、双分支、分支汇合、三种 goto、正负跳转、helper、无效 offset 和不完整输出。

## 3. SSL 完整证据链

`webview-client.js` 显式解析 owner/method/register token，验证 WebView receiver 类型来源、Client new-instance/构造/setWebViewClient 的同一寄存器关系。`finding-analyzer.js` 还要求 proceed 来自同 candidate client 的精确 onReceivedSslError descriptor 及无条件 CFG，不再接受其他 Client/Callback 或仅动态类名作为注册证明。

测试覆盖完整链、其他 Client、其他 Callback、其他 WebView receiver、无 Callback/无 proceed、v1/v10、无效 ASC 格式和未解析谓词。

真实 ASC `run_20261229T102257Z_d7e27958`：WebView v0 有 check-cast 来源，Client v1 构造/注册匹配；CustomWebViewClient 的 proceed 为 UNCONDITIONAL_PROCEED，null_guard_direction_verified=true，offset_unit=byte。

## 4. 文档一致性

- `global-review-supplemental-fixes.md` 已改为真实提交并推送 `7e983b456880179eaf9ec0d55e0ec859dd402dbf`，删除过时 staged/index.lock 状态。
- `llm-refactor-delivery.md`、`global-review-five-fixes.md` 保留各自真实历史提交，不再写无新 SHA。
- Harness、Production MCP 注册、Production 模型调用和真实 Android Executor 分开陈述；旧共同方法名 CONFIRMED 记录已被最终上下文规则取代。

## 5. 全量测试统计

实际命令：`npm test`、`npm run check`、`python3 scripts/verify_executor_run.py runs/run_20261229T105044Z_49de1a2a`。

- Node：76 PASS / 0 FAIL / 0 SKIP。
- Python：16 PASS / 0 FAIL / 0 SKIP。
- 合计：92 PASS / 0 FAIL / 0 SKIP。
- 真实 Executor/Artifact：15 PASS / 0 FAIL。
- 静态检查与 git diff --check：PASS。

## 6. 未解决问题

现有 Frida MCP 无法提供真实根调用上下文，Source→Sink 动态数据流仍只能 INCONCLUSIVE。需要未来由可审查的 Hook 能力提供 enter/exit 根上下文，不允许通过共同方法名、时间接近或 Hash 绕过。

真实模型 Provider 仍 DNS BLOCKED，不能完成自然语言 Production E2E。

## 7. Production E2E 状态

**Production E2E: NOT RUN。** 没有成功 Pi 自然语言模型调用，未将 Harness 或 MCP 注册写成 Production E2E PASS。

真实 Android Executor（非 Production E2E）：
- Run：`run_20261229T105044Z_49de1a2a`
- 设备：Pixel 4 XL `9B071FFBA005TL`
- APK：InsecureShop `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- ASC：真实 Source refs、Client 注册与 SSL CFG。
- Frida：Source/Sink 均命中，Sink Canary MATCHED，但 root context 缺失，Source→Sink UNCONFIRMED。
- Artifacts：`runs/run_20261229T105044Z_49de1a2a/evidence/`、`runtime/frida/`、`report/report.md`。

## 8. Git 状态与最终 Commit SHA

基线（已确认存在于 main/origin/main）：`7e983b456880179eaf9ec0d55e0ec859dd402dbf`。本轮全部修改已 staged，但 `git commit -m "fix: verify invocation and SSL evidence chains"` 因 `.git/index.lock` 权限失败，故本轮新 Commit SHA 与 Push 均为 **BLOCKED**，未将基线冒充本轮提交。可在可写 `.git` 的环境执行该 commit 命令和 `git push origin main`。
