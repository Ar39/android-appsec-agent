# MCP 集成矩阵

| 阶段 | 职责 | Pi 原生工具名 | 返回处理 | 失败策略 |
|---|---|---|---|---|
| S0 | 打开 APK | `mcp__asc_mcp__load_artifact` | 保存 analysis_id/hash/capabilities | S0 BLOCKED，停止动态阶段 |
| S0 | 包名/版本 | `mcp__asc_mcp__apk_get_summary` | 与可选用户 package 校验 | 不匹配则失败 |
| S1 | Manifest | `mcp__asc_mcp__apk_get_manifest` | 组件、exported、XML 入工件 | S1 BLOCKED |
| S1 | WebView 类 | `mcp__asc_mcp__apk_list_classes` | 仅保存相关类索引 | 空结果不等于无漏洞 |
| S1 | API 调用点 | `mcp__asc_mcp__apk_find_method_references` | 保留 class/method/descriptor/offset | 单项失败记限制，不伪造 |
| S1 | 上下文源码 | `mcp__asc_mcp__apk_get_class_source` | 完整 source 入文件，Planner 用摘要 | 缺失项标 UNAVAILABLE |
| S1 | 精确指令 | `mcp__asc_mcp__apk_disassemble_method` | 完整指令入文件 | 缺失项标 UNAVAILABLE |
| S1 | 调用图 | `mcp__asc_mcp__apk_get_call_graph` | 当前目标实测内部错误 | 写 UNAVAILABLE，不阻塞其他静态证据 |
| S3 | 设备/应用/进程 | `mcp__frida_mobile_mcp__{list_devices,list_applications,list_processes}` | 使用实测 `device_id` 参数 | 无设备则 BLOCKED |
| S3 | Attach/Spawn | `mcp__frida_mobile_mcp__{attach_process,spawn_process,resume_process}` | session/pid 入 probe 工件 | 有限重试，禁止无限重启 |
| S3 | 固定 Hook | `mcp__frida_mobile_mcp__hook_method` | hook/session 状态和完整返回入工件 | 关键 Hook 失败则 probe BLOCKED |
| S3 | 消息/证据 | `mcp__frida_mobile_mcp__{get_messages,get_status,export_evidence_bundle}` | 原始消息和 evidence_id 可追溯 | 无命中不可判安全 |
| S3 | 清理 | `mcp__frida_mobile_mcp__detach_session` | detach 结果入工件 | 记录清理失败 |
| S3 | 设备锁和触发 | 自研 Session/Trigger CLI（非 MCP） | 每次验证 lease+fencing+session | 过期/陈旧操作全部拒绝 |

## 不重复实现

APK/DEX/Manifest/反编译/引用查询全部由 ASC 负责；Attach、Java Hook、参数/返回值/堆栈和 Hook 消息由 Frida MCP 负责。项目不 fork 或修改这两个第三方服务，也不实现第二个生产 MCP Client。

## 环境阻塞记录

当前 Codex 沙箱中的任意 Node 子进程未枚举到 USB Frida 设备，但独立获批命令已看到真实 Pixel。阶段 F 必须经项目的真实 Pi 入口复测；若仍失败，最终状态只能是 BLOCKED，不得生成模拟 Hook 证据。

## LLM 架构改造更新（2026-12-29）

- 生产与 Live Harness 通过 `canonicalMcpToolName/resolveMcpToolName` 共用实际注册表解析；不再分别硬编码前缀。
- `.pi/mcp.json` 已恢复 `frida-mobile-mcp`，custom scripts 仍为 0。
- Planner/Finding 使用 `ctx.modelRegistry.complete`，ASC/Frida 仍走原生 `ctx.executeTool`。
- 当前 Pi 自然语言与真实模型调用因 `ENOTFOUND gz3.nbotu.com` BLOCKED；真实 Executor fixture 单独通过，不扩大为模型验收。

## Global Review 兼容性修复验收

- `pi.getPendingNamespaces()` 的 ready Promise 用于等待 codemode/deferred MCP 注册，避免把 connecting 误判为 missing。
- Production 诊断 `runs/pi-production-mcp-compatibility.json`：PASS；ASC 25、Frida 71 个实际工具注册，必需工具缺失为 0，hook_method 解析为 `mcp__frida_mobile_mcp__hook_method`。
- 单测同时覆盖 `mcp__frida__*`、`mcp__frida_mobile_mcp__*`、ASC 别名、缺工具和危险工具别名绕过。
- Production 自然语言/实际 MCP 调用仍因 provider DNS 失败 BLOCKED；Harness 的真实 ASC/Frida 调用不替代 Production 调用验收。

## configured/registered/resolved/available 补充修复

`mcp.js` 直接读取用户和项目 `mcp.json` 并合并配置，不再硬编码 configured。`available` 仅在有效配置、真实注册和必需工具解析都成立时为 true；`actual_call_status` 默认 NOT_ATTEMPTED。多个 Frida 别名候选会明确报 Ambiguous，不再静默选择。

Production 最新诊断 `runs/pi-production-mcp-compatibility.json`：ASC/Frida 四个状态均为 true，配置来源真实记录，但模型调用仍因 `ENOTFOUND gz3.nbotu.com` BLOCKED，不能写成自然语言调用成功。
