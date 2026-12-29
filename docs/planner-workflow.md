# Pi Planner 工作流

`android_webview_test` 是唯一模型入口，实现在 `extensions/android-appsec/`。Planner 通过 Pi Extension `ctx.executeTool()` 调用原生 MCP，ASC/Frida 原始结果完整落盘，模型只接收 run 摘要。

## 状态机

- **S0**：建立 run/锁和 manifest；SHA256；ASC load+summary 得到包名；真实设备发现与安装检查。失败则停止 S1–S3，并生成 BLOCKED 报告。
- **S1**：Manifest、WebView 类、8 组直接方法引用、相关源码、反汇编/调用图可用性。调用图失败只记 UNAVAILABLE，不伪造图。
- **S2**：按静态调用点、Intent 来源和 Manifest 可达性生成 probe；写 attack surface、hook 目标、触发、预期、成功标准和失败策略。
- **S3**：获取设备 Lease；校验 Frida serial；每个 probe 执行快照→Attach/Spawn→固定 Hook→受限触发→get_messages→后快照→证据导出→Detach。进程身份变化时 Planner 最多允许一次重试。
- **S4**：按静态与动态证据生成五态 Finding，写 evidence index。未命中不能反判安全。
- **REPORT**：从最终 manifest、probe 和 finding 生成 Markdown，保留限制和相对工件路径。

每个阶段都有 pending/running/completed/blocked/failed 状态和日志。S0/S1 的失败不会继续伪装成动态执行；S3 受阻后仍执行 S4/REPORT，以明确记录 BLOCKED 和未覆盖范围。

## 超时、重试与并发

MCP 默认 60 秒超时，APK load/source 为 90 秒；Session CLI 默认 45 秒。没有通用自动重试，只有进程变化且本次无命中的 probe 可重试一次。每次 run 有唯一 ID 和 `.run.lock`，历史 run 不覆盖。中断后 manifest 最后 running 阶段标识中断点，V1 新建 run 而不是自动续跑。

## 上下文控制

完整 MCP 返回、源码和消息位于 `static/asc/raw`、`runtime/frida`、`runtime/probes`。工具最终返回仅含 run_id、报告路径、finding 计数和 probe 覆盖。Pi 的 nested tool calls 保留真实 ASC/Frida 调用记录。
