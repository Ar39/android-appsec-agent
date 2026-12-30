# Artifact 与 Finding 契约

## Run 标识

- `run_id`：`run_<UTC 时间>_<随机后缀>`，每次执行新建，绝不覆盖历史 run。
- `session_id`：由 Session/Trigger 在成功取得设备锁后生成。
- `probe_id`：由 Planner 按静态证据顺序生成 `probe_001...`。
- 同一 run 使用排他 `.run.lock`；锁已存在时拒绝第二个 Planner。V1 不自动续跑中断 run，manifest 中最后的 `running` 阶段就是中断点，新测试创建新 run。

## 通用工件规则

每个 JSON 工件至少包含 `created_at`（UTC ISO8601）和 `source_tool`。原始 MCP 返回完整落盘，Pi 只接收摘要和相对路径。`manifest.json` 额外包含 run/target/device/tools/status/created_at/phases/updated_at。所有证据路径均相对于 `runs/<run_id>/`，probe 运行工件包含 run 对应的 `probe_id` 与 `session_id`。

```text
runs/<run_id>/
├── manifest.json
├── .run.lock                 # 仅运行期间存在
├── static/asc/raw/           # ASC 原始返回
├── static/asc/{manifest_analysis,webview_classes,webview_methods,call_graph,static_findings}.json
├── plans/{attack_surface,probe_plan}.json
├── runtime/sessions/         # LeaseStore 写入
├── runtime/probes/           # 每个 probe 的真实执行结果
├── runtime/frida/            # Frida 原始返回和 evidence bundle
├── evidence/                 # 规范化静态/动态证据索引
├── findings/findings.json
├── report/report.md
└── logs/planner.jsonl
```

`call_graph.json` 的条目可以是 `UNAVAILABLE`，必须带真实错误引用。`hook_hits=[]` 只表示本次未采集到消息，不表示不存在调用或漏洞。

## manifest.json

```json
{
  "run_id": "run_xxx",
  "target": {"package": "com.example.app", "apk_path": "/absolute/path.apk", "apk_sha256": "sha256"},
  "device": {"serial": "device_serial"},
  "tools": {"asc": {}, "frida": {}, "session_trigger": {"version": "0.1.0"}},
  "status": "running",
  "created_at": "timestamp",
  "updated_at": "timestamp",
  "phases": {
    "S0": {"status": "pending"}, "S1": {"status": "pending"},
    "S2": {"status": "pending"}, "S3": {"status": "pending"},
    "S4": {"status": "pending"}, "REPORT": {"status": "pending"}
  }
}
```

## Probe 结果

必要字段：`probe_id,session_id,pid_before,pid_after,hook_status,hook_hits,trigger_status,process_changed,artifact_paths,limitations`。`pid_before/pid_after` 是进程身份对象数组，不只是数字；身份包含 `pid,boot_id,start_ticks,cmdline`。可选 `frida_session_id,hook_installations,trigger_result,process_change,retry_count,error`。

## Finding Contract

每个 finding 必须包含：

- `finding_id,vulnerability_type,title,severity,confidence,affected_component`
- `description,static_evidence,dynamic_evidence,verification_steps,limitations,status`
- `status` 只能是 `VULNERABLE | NOT_VULNERABLE | INCONCLUSIVE | BLOCKED | NOT_REACHED`

证据项使用 `{kind,summary,artifact_path,pointer,probe_id?}`。动态证据必须来自真实 Frida 返回；不得由 Planner 构造一条“命中”来代替。置信度为 `HIGH | MEDIUM | LOW`。

状态约束：

1. `VULNERABLE`：静态和/或动态证据足以成立，并说明可达上下文。
2. `NOT_VULNERABLE`：相关分支已覆盖且有充分反证；无 Hook 命中永远不足以单独得出此状态。
3. `INCONCLUSIVE`：有风险信号但缺少利用条件、来源/配置/覆盖等关键证据。
4. `BLOCKED`：设备、权限、工具或环境阻止验证。
5. `NOT_REACHED`：Hook/触发已执行但目标业务路径未成功到达。

## 1.1 增量：LLM 分析与客观证据（向后兼容）

新 run 的 manifest 增加 `contract_version: "1.1"`；原有 run/target/device/tools/status/phases 和目录保持兼容。新增文件而不是改变旧字段含义：

- `plans/model_planner_round_N.json`：模型输入/输出和模型身份。
- `plans/probe_plan.final.json`、`probe_plan_round_N.json`：初始与补充计划。
- `evidence/validation_round_N.json`：客观验证事实、冲突、evidence_catalog。
- `findings/model_analysis_round_N.json`：Finding Analyzer 原始模型响应。
- `evidence/executor_validation.json`：仅 Executor fixture 使用，不代表 LLM 分析。

Finding 保留原字段并增量 `finding_candidate_id,attack_path,counter_evidence,coverage_conditions,missing_evidence`。模型响应中的证据先使用 `static_/dynamic_/counter_/execution_` ID，代码解析成原有 `kind,summary,artifact_path,pointer,probe_id`，旧报告读取器可继续使用。

`test_scope=REAL_DEVICE_EXECUTOR_FIXTURE_NOT_LLM` 明确表示没有运行 LLM 或 Finding Analyzer，不能据此声明漏洞验收通过。

## Global Review 五项修复的增量事实

- 组件 `reachability` 分离 `externally_reachable`、`test_triggerable`、`triggered`，并分别保存 reachability/trigger evidence 与 limitations；三者不可互相赋值。
- SSL 方法增加 `ssl_control_flow`，状态来自 ASC 指令级分类，而非源码 substring。
- URL Probe facts 增加 `url_evidence_states`：`URL_LOAD_OBSERVED`、`UNTRUSTED_URL_SOURCE_IDENTIFIED`、`URL_SOURCE_TO_LOAD_CONFIRMED`、`CANARY_MATCHED`、`ATTACK_PATH_UNCONFIRMED`。
- `evidence/mcp-compatibility.json` 保存真实注册工具、解析后的必需工具和 missing_tools；`runs/pi-production-mcp-compatibility.json` 是 Production 初始化诊断，不是 Harness 结果。
- Session/Trigger 成功结果增加 `component/test_triggerable/triggered/trigger_evidence`；只有真实 `am start` 的 `Status: ok` 且无错误才设置 triggered=true。

## Source→Sink 与 MCP 四维状态（补充修复）

- `source_sink_correlation` 仅在同 run/device/process/thread、Source 先于 Sink、Source/Sink 参数精确等于同一唯一 Canary、共同业务调用帧及 ASC 静态调用位置都成立时为 CONFIRMED。字段包含 run_id/device_id/target_process/invocation_id/source_event_id/sink_event_id/canary_id/argument_sha256/call_chain。两个独立 Hook 命中不能拼接。
- `ssl_control_flow` 增加 basic_blocks、paths、分支目标、all_terminal_paths_reach_sink 和 unresolved_helper_calls；只有完整路径可解析时才分类。
- `client_registrations` 使用 new-instance、构造和 setWebViewClient 的寄存器关联验证精确 client 类；动态证据使用 registered_client_class。
- MCP 诊断拆为 configured/registered/resolved/available，configuration_sources、reasons、suggestions 和 actual_call_status；available 不代表真实调用成功。

## 最终调用实例与 SSL 证据链

- Source/Sink 的 `invocation_id` 只能来自运行时 `invocation_context.root_invocation_id`，禁止事后根据两个事件 Hash 生成。缺失上下文时为 INVOCATION_CONTEXT_UNAVAILABLE；嵌套事件可共享 root，递归/重复调用必须隔离。
- `ssl_control_flow` 记录 offset_unit、Null Guard 分支方向、基本块与所有路径；ASC 当前实测 offset 为 byte，DEX branch operand 为 code unit，换算为 ×2，支持显式 code_unit fixture。
- `client_registrations` 包含 client_instance 与 webview_instance 的精确寄存器、构造/注册 offset 和 provenance；Finding 还需同 client 类、同 onReceivedSslError descriptor 的 proceed CFG。

## 真实 run 证据判定增量

- Source/Sink 关联增加 `evidence_levels`：exact_value_match、context_association、static_dataflow_support、invocation_association。多个 Source 候选按完整证据评分，精确值 Source 不被高层不匹配 Source 覆盖；invocation_id 仍只能来自真实 root context。
- Finding 增加向后兼容字段 `finding_status`、`static_status`、`dynamic_status`、`confirmation_basis` 和 `proceed_scope`。静态完整 SSL 链可独立 CONFIRMED，动态 callback 可为 NOT_REACHED，两者不冲突。
- `intent_redirections` 保存 extra_key、Source/start offsets、intent register、Null Guard、原始指令、verified 和 target_component=null 等限制。
- Probe 报告分别统计 executed、trigger、hook、target_path 和 finding status。
- ADB `_shell` 使用 `shlex.quote` 序列化设备端命令，保留 URL query、run_id、probe_id、nonce 和 shell 特殊字符。

## P0/P1 证据完整性增量

- `runtimeInvocationContext` 只接受真实 root_invocation_id；局部 invocation_id 不能回退为 root。
- Source/Sink 失败结果保留 source_event_id、sink_event_id、source_value、sink_value、association_reason 和 validation_failure_reason；成功结果同样保留，缺候选时为 null。
- Probe coverage 分离 source_reached、sink_reached、full_path_reached；target_path_reached 仅是 full_path_reached 的兼容别名，不再表示任意 Hook 命中。
- Finding 增加 probe_dynamic_status 明细。聚合 dynamic_status 支持 PARTIAL_REACHED 和 PARTIAL_BLOCKED，BLOCKED 不覆盖其他 Probe 的 REACHED 证据。
- Intent redirection 增加 evidence_status 和 uncertainty_reason，寄存器覆盖或异常分支时为 INCONCLUSIVE。

## Evidence Integrity Boundary 增量

- `probe_dynamic_status` 同时包含 coverage_status、execution_status、source_reached、sink_reached 和 full_path_reached；BLOCKED 与 FULL_PATH_REACHED 可以并存，执行阻断不会被改写为 COMPLETED。
- root_method_signature 只读取真实根签名；普通 method_signature 仅作为当前 Hook 方法信息，缺失根签名时 invocation 关联失败。
- Intent 局部分支分析识别全部 Dalvik 条件族并解析 code-unit 目标到 ASC byte offset。分支绕过、Null Guard 方向错误、目标无法解析、覆盖写入和不支持指令均返回 INCONCLUSIVE。

## Dalvik 寄存器读写语义

- `REGISTER_OPCODE_SEMANTICS` 显式区分 destination=first、field_value、object_reference、invocation_registers 和无寄存器写入；未知 opcode 或异常 operands 返回 REGISTER_WRITE_UNKNOWN，不得默认为未覆盖。
- move/const/new-instance/iget/sget/aget/instance-of/array-length/move-exception/cmp/算术与类型转换使用第一个寄存器作为 destination。iput/sput 是字段写入，不等同于目的寄存器覆盖；invoke/return/throw/monitor/if 不视为 destination 写入。
- check-cast 仍被识别为目的寄存器写入，但同引用类型精化保留对象身份，不破坏局部 Intent 数据流；实例覆盖、不同对象写入、未知指令均 INCONCLUSIVE。
