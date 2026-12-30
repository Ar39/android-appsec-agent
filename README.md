# Pi Android AppSec Agent — LLM-driven WebView V1

Pi 是唯一 Agent 和模型入口。LLM 负责攻击面、Source→Sink、Probe Plan、补充探测和 Finding 分析；确定性代码负责 ASC/Frida 执行、Session Lease、工件与客观 Evidence Validation。

## 环境

- Pi 1.12+、Node 22.19+、Python 3.11+
- 可用的 Pi 模型 provider（真实 LLM 闭环的硬依赖）
- `asc-mcp`、`frida-mobile-mcp`、ADB、frida-server、已授权 Android 设备
- 目标 APK 已安装；从项目根目录启动，使 ASC allowed root 包含 APK

## 运行

```bash
npm run start
# 帮我检测 /absolute/path/InsecureShop.apk 的 WebView 漏洞。
```

模型不可用或输出非法时系统安全失败，不回退到固定漏洞规则。模型不能生成 Shell 或任意 Frida 脚本，只能选择 H01–H08 模板。

## 测试

```bash
npm test
npm run check
```

124 项自动化测试与真实设备测试分开记录。当前真实 Executor fixture：

```bash
.venv/bin/python scripts/insecureshop_live.py --executor-fixture
python3 scripts/verify_executor_run.py runs/<run_id>
```

该 fixture 不调用 LLM、不生成漏洞结论，只验证 Executor 和 Evidence Validator。完整交付与当前 BLOCKED 项见 `docs/llm-refactor-delivery.md`。

Global Review 五项统一修复矩阵与证据见 `docs/global-review-five-fixes.md`。

本轮补充修复见 `docs/global-review-supplemental-fixes.md`。

最终定向修复见 `docs/final-targeted-remediation.md`。

真实检测证据缺陷修复见 `docs/real-run-evidence-remediation.md`。

P0/P1 证据完整性修复见 `docs/p0-p1-evidence-integrity.md`。

本轮边界修复见 `docs/evidence-boundary-fix.md`。

Dalvik 寄存器语义修复见 `docs/dalvik-register-semantics.md`。
