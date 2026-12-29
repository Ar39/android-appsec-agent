# Pi Android AppSec Agent — V1 WebView

独立的 Pi Android WebView 安全检测闭环。Pi 原生调用 ASC 与 Frida MCP，自研部分仅为 Planner、工件、证据验证和设备 Session/Trigger。

## 环境

- Pi 1.12+，Node 22.19+，Python 3.11+
- 已安装 `asc-mcp`、`frida-mobile-mcp`、ADB、可用 frida-server
- 一台已授权 Android 测试设备，目标 APK 已安装
- 从项目根目录启动，使 `.pi/mcp.json` 的 `${PWD}` 指向 APK 允许根目录；其他目录的 APK 需加入 ASC allowed roots

## 运行

```bash
cd /Users/leefz/Downloads/android-appsec-agent
npm run start
# 在 Pi 中输入：帮我检测 /absolute/path/InsecureShop.apk 的 WebView 安全问题。
```

也可直接 `pi --approve`（项目 `.pi` extension 与 `.pi/skills` skill 会被发现）。多设备时在请求中给出 serial。输出位于 `runs/<run_id>/report/report.md`。

## 测试

```bash
npm test
npm run check
```

单元测试不是设备测试。真实验收必须查看 run 中 ASC/Frida 原始返回、触发结果和 Finding 证据。V1 禁止任意 LLM Frida 脚本、任意 UI 探索、自动登录和多设备调度。

## 当前验收状态与 live harness

最终真实设备 run 为 `runs/run_20261228T160623Z_aead7ddf/`，31 项工件检查通过；完整结论见 `docs/v1-acceptance.md`。当前模型 provider 网络不可用，因此 Pi 自然语言自主验收仍 BLOCKED。

`npm run start -- --live-harness`（或 `.venv/bin/python scripts/insecureshop_live.py`）是仅用于本机 InsecureShop/指定 serial 的真实设备测试适配器，不是生产 Agent。它连接真实 MCP，不生成模拟结果。验证已有 run：

```bash
python3 scripts/verify_run.py runs/<run_id>
```
