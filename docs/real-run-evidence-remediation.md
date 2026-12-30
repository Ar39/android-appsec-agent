# 真实检测证据判定缺陷修复（2026-12-30）

## 根因与修改文件

| 问题 | 实际根因 | 修改文件与行为 |
|---|---|---|
| Source→Sink 错误拒绝 | 关联按首个失败原因返回，高层 Intent.getData 的不匹配掩盖 Uri.getQueryParameter 的精确匹配 | `evidence-validator.js` 对候选按完整证据评分，分别输出 exact/context/static/invocation 四级证据；缺 root context 仍不伪造 |
| SSL 静态独立确认失败 | Analyzer 将模型展示文本 affected_component 当成精确 Java 类名 | `finding-analyzer.js` 从真实 proceed 方法唯一确定实现类，校验 entry Activity 注册和 CFG；增加 finding/static/dynamic 三态及 VALID_NON_NULL_HANDLER |
| Intent redirection 证据遗漏 | API 索引缺少 getParcelableExtra/startActivity，且目标方法排在反汇编截断列表之后 | 新增 `intent-redirection.js`；`static-analysis.js` 增加直接引用并保证应用包内相关方法反汇编；catalog/model/report 传递原始指令关系 |
| Canary 参数丢失 | adb shell 把 `&` 当设备 shell 控制符，不是 Planner 截断 | `src/android_appsec/adb.py` 使用 `shlex.quote` 序列化完整设备命令，URL extras/query 不再被 shell 拆分 |
| Probe/Finding 状态混淆 | 执行、触发、Hook、目标覆盖混在单一结果中 | `report.js` 分维度统计；Finding 增加 static/dynamic 状态，报告可表达 VULNERABLE + dynamic NOT_REACHED |

## 五项修复结果

1. **Source→Sink**：精确 Source 优先，但不匹配的上下文不会升级为 CONFIRMED；历史 run 001 重放为 exact/context/static=true、invocation=false，最终 INVOCATION_CONTEXT_UNAVAILABLE。
2. **SSL**：完整 WebView/Client/Callback/proceed 链可 STATIC_INDEPENDENT 确认；无注册、cancel、未知谓词、错误实例或 Manifest 矛盾仍 INCONCLUSIVE。动态 callback 未到达不是反证。
3. **Intent redirection**：真实 ASC 成功得到 `extra_intent@76 → startActivity@92`，类/方法/指令可引用；target_component 仍为 null，不自动确认漏洞。
4. **Canary**：端到端 shlex 序列化测试保留 run_id/probe_id/nonce、&、单引号和特殊字符。历史输入不完整仍为 MISMATCHED，不重写历史证据。
5. **状态统计**：报告分别显示 executed、trigger、hook、target path 和 finding/static/dynamic 状态。

## 自动化与集成测试

- Node：85 PASS / 0 FAIL / 0 SKIP。
- Python：17 PASS / 0 FAIL / 0 SKIP。
- 合计：**102 PASS / 0 FAIL / 0 SKIP**。
- `npm run check`、`git diff --check`：PASS。
- 真实 ASC 集成（非设备动态测试）：`run_20261230T030448Z_b616525c` 提取到 Intent redirection 原始关系。
- 历史工件重放（非新设备测试）：Finding 003 为 VULNERABLE + static CONFIRMED + dynamic NOT_REACHED；Source 001 精确值匹配成立但缺真实 root invocation。

## 真机状态

**本轮真机 Executor 测试：PASS（19 项工件检查），但不是 Production E2E。** 设备恢复后，Pixel 4 XL `9B071FFBA005TL` 上的 `InsecureShop` 进程可见，真实 run `run_20261230T031053Z_0ad5a81a` 完成。probe_002 的 Bundle.getString 和 loadUrl 参数与完整 Canary 完全一致（run_id/probe_id/nonce 均保留），probe_001/002 均 MATCHED，SSL probe 为 NOT_REACHED。Lease 正常 release。Pi 自然语言模型驱动的 Production E2E 仍未执行。

## 安全边界

- 静态确认 SSL 要求：精确 callback、有效非空 Handler 路径 proceed、无有效 cancel 路径、无未解析 helper、精确 Client 实例和 WebView receiver 注册关系，以及合法外部前提。
- Source→Sink 值传播和静态关系不等于漏洞成立；攻击者可控性、配置、Bridge 和实际影响仍需 Finding Analyzer。
- 缺真实 root_invocation_id、目标组件可控性不明、注册链不完整、Canary 不完整、事件进程/时间/invocation 不匹配时保持 INCONCLUSIVE。
- 动态未到达仅写 dynamic_status=NOT_REACHED，不自动改判安全，也不推翻完整静态证据。

## 已知遗留问题

当前 Frida MCP 仍未提供真实 root invocation context，因此动态 Source→Sink 调用级关联不可用。ADB quoting 已通过真实设备验证，完整 Canary 无截断；当前 Frida MCP 仍未提供真实 root invocation context。Intent redirection 的目标组件可控性未证明。

## Git

基线：`5ecf47cbd5fb48059dc5753f05f968597e12a37c`。全部修改已 staged，但 `git commit -m "fix: correct real-run evidence validation"` 因 `.git/index.lock` 权限被拒绝，因此本轮新 Commit SHA 为 **BLOCKED**，工作区不是干净状态。可在可写 `.git` 的环境执行同一提交命令。
