# Frida MCP 能力审计

- 审计时间：2026-12-28（Asia/Shanghai）
- 服务：`frida-mobile-mcp` 0.7.3，stdio，Pi 实测状态 `connected`
- frida-node：17.32.3（`doctor` 实测）；Frida CLI：17.15.1
- 原始证据：`evidence/pi-mcp-list.json`、`evidence/mcp-tool-schemas.json`、`evidence/frida-capability-results-sandboxed.json`

## 工具清单与 V1 取舍

Pi 实测注册 71 个工具。V1 只允许 Planner 调用以下实际存在的工具：

| 能力 | 实际工具与关键参数 | 状态 |
|---|---|---|
| 服务状态 | `get_status(response_format)` | CONNECTED；真实 USB 下的 sessions/recent_detaches 待端到端复测 |
| 设备枚举/选择 | `list_devices`, `select_device(device_id)` | 沙箱内 MCP 只见 local/socket/barebone；USB UNVERIFIED |
| 应用/进程枚举 | `list_applications(device_id)`, `list_processes(device_id)` | 工具存在；首次审计误用 `device`，该次空结果无效，不作设备结论 |
| Attach/Spawn/Resume | `attach_process(target,device)`, `spawn_process(program,device)`, `resume_process(pid,device)` | UNVERIFIED，待真实端到端 |
| Java Hook | `hook_method(session_id|target,method,device,log_args,log_retval,log_backtrace,spawn)` | UNVERIFIED，待真实端到端 |
| Hook 消息 | `get_messages(session_id,...)` | UNVERIFIED |
| Session 状态/Detach | `list_sessions`, `get_status`, `detach_session(session_id)` | UNVERIFIED |
| 证据导出 | `get_evidence(evidence_id)`, `export_evidence_bundle(session_id|evidence_ids,out_path,...)` | UNVERIFIED |
| 卸载/停止 | `unload_script`, `stop_instrumentation` | UNVERIFIED；V1 优先 detach |

完整 schema 和其余工具名称见 `evidence/mcp-tool-schemas.json`。`explore_app`、`trace_method`、`execute_script`、`search_classes_and_methods`、`describe_class`、`validate_script` 等虽真实注册，但 V1 不依赖。

## 真实环境观察

- 独立、已获批的 `adb devices -l` 实测：`9B071FFBA005TL`，Pixel 4 XL / coral，状态 `device`。
- 独立、已获批的 `frida-ps -U` 实测：USB 上存在 PID 13828 `InsecureShop`（仅该时刻观察，不作为后续 PID 身份依据）。
- 沙箱内启动的 MCP/Node 进程无法枚举此 USB Frida 设备，仅返回 local/socket/barebone。这是当前自动化执行环境限制，不能写成“没有 Android 设备”。
- `frida-mobile-mcp doctor` 的 Node、frida native binding、Java/ObjC bridge 为 OK；ADB/USB 检查受同一沙箱限制。`fritap` 不在 V1 范围。

## 配置裁剪

- 保留 Pi `codemode` exposure，由 Planner 原生 `ctx.executeTool()` 调用，模型不直接面对 71 个工具。
- 禁用 V1 的 `mobile_action`、`drive_coverage`、`explore_app` 任意 UI 路径。
- 禁止 `execute_script`、`write_memory`、`inject_library`、`adb_shell` 和任意自定义脚本。用户级 `FRIDA_MCP_ALLOW_CUSTOM_SCRIPTS=1` 是过宽配置，项目覆盖为 `0`；V1 仅固定 `hook_method` 模板。
- 不使用 SSL pinning bypass、内存扫描、native hook、frida-server 安装/停止等无关能力。
- Frida MCP 自带 ADB/UI 工具与 Session/Trigger 重叠；项目统一由 Session/Trigger 做 Activity/DeepLink/Intent 和锁，不调用 MCP 的 ADB/UI 工具。

## 缺口

- Session 独占锁、Lease/fencing、进程 boot/start-time 身份不由 Frida MCP 提供，必须自行实现。
- `hook_method` 没有 `probe_id` 参数；Planner 以一次 probe 的 attach/hook/trigger/get_messages/detach 边界和工件路径建立关联。
- 真实 Hook 命中、消息格式、进程重启恢复和证据导出必须通过阶段 F 验证；在完成前均不得标 PASS。

## 阶段 F 真实设备复测更新（覆盖此前 UNVERIFIED）

最终权威 run：`runs/run_20261228T160623Z_aead7ddf/`。

- USB `list_devices`：PASS，返回 Pixel 4 XL / `9B071FFBA005TL`。
- `list_processes` + `attach_process`：PASS；三次 Attach 均成功。进程显示名可能为 `InsecureShop`，生产实现已改用 `/proc` 包名身份快照判断，避免误 Spawn。
- `hook_method`：PASS；loadUrl、WebSettings、setWebViewClient、SSL 目标均真实安装。最终两条 loadUrl 和一条 client 注册为 `hook_invocation`。
- `get_messages`：PASS；真实返回 `hook_status` 与 `hook_invocation`，Validator 只把后者作为方法命中。
- `export_evidence_bundle`：PASS；三个 bundle 均存在且非空。
- `detach_session`：PASS；最终 run 全部正常 detach。
- `spawn_process`/`resume_process`：历史 run 真实调用成功，且实测 spawn 已返回 session_id；双 Attach 导致 process-crashed。代码已改为复用 spawn session，但修正后的 Spawn 路径仍 UNVERIFIED。
- `get_status`/进程重启：历史 run PASS，真实记录 `process-crashed`、`recent_detaches` 和一次 Planner 重试。

Pi LLM 自然语言调用仍因 provider 网络不可用未验证；上述 PASS 来自同一 Planner 的 live harness + Pi MCP SDK + 真实服务/设备。

## H01–H08 模板改造复测

当前 Executor fixture `run_20261229T055046Z_c7102453` 使用新 H03/H05 模板和结构化安装信息。probe_001 的严格 Canary MATCHED，probe_002 MISMATCHED，probe_003 SSL 无 invocation。进程、Run、时间和方法关联无冲突；证据 bundle 正常导出。该结果只证明 Executor/Validator，不证明真实 LLM Planner 或 Finding Analyzer。
