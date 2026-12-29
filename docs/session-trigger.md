# Session / Trigger

## 边界

自研 Python 模块只负责设备发现、目标安装检查、设备独占 Lease、Activity/DeepLink/受限 Intent、进程身份快照和变化比较。Frida Hook 与漏洞判断仍分别由 Frida MCP 和 Pi 负责。

## Lease

全局记录位于 `runs/.locks/<serial>.json`，同设备操作由 `flock` 互斥。记录包含 `device_serial,target_package,session_id,lock_owner,lease_token,lock_expiry,fencing_token`。有效 Lease 存在时其他 run 得到 `device_busy`；过期后新 Session 的 fencing token 单调递增。每次 S3 ADB 操作前后都验证 serial/session/run/token/fencing 和过期时间，旧 Session 得到 `stale_lease` 或 `lease_expired`。release 也只能删除当前 token 对应的锁。

默认 Lease 120 秒，可续租，允许范围 15–300 秒。V1 是单设备执行，不做多设备并行调度。

## 触发限制

- Activity：显式组件，Activity 必须属于目标 package。
- DeepLink：只使用 `am start -W -a android.intent.action.VIEW`，scheme 必须来自 S2 的静态 Manifest allowlist，限制目标 package/Activity。
- Intent：必须显式组件，action 必须来自 S2 allowlist；V1 仅允许一个有界字符串 extra：`url`。URI 有长度、控制字符和 scheme 校验。
- 不开放 shell 字符串、任意 extra、UI 遍历或自动点击。

## 进程身份

快照组合 `boot_id + pid + /proc/<pid>/stat start_ticks + cmdline`。同 PID 的 start_ticks 改变也算进程重启；Activity 切换但身份不变不算重启。读取失败会进入 `limitations`，不会静默忽略。WebView renderer 不被误当成目标 package 主进程；其独立进程覆盖限制会写入报告。

## 已执行测试

9 个 Python 单元测试通过（Lease 竞争/过期/fencing/release、进程 PID 复用、组件/action 限制）。这些是主机逻辑测试，不是 Android 真实设备 PASS；真实触发结果仅在阶段 F 的 run 工件中声明。

## 真实设备复测

最终 run `run_20261228T160623Z_aead7ddf` 中，安装检查、DeepLink、受限 Intent、进程前后快照、Lease 续租和 release 均为真实成功。最终没有进程变化；历史 run 真实观察过进程崩溃/变化和一次重试。独立 Activity 启动与修复后的 Spawn 路径未在最终 run 覆盖，不标为最终 PASS。
