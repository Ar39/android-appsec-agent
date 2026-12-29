# 大模型职责改造前审计（2026-12-29）

## 已有能力

- Pi Extension 能完成 S0–S4，生产路径通过 `ctx.executeTool()` 调 MCP；此前 live harness 与真实 Pixel/InsecureShop 已验证 ASC、Attach、Hook、Intent/DeepLink、证据导出。
- Executor、Session/Trigger、Lease/fencing、进程身份、Artifact Store、原始工件和报告可以直接复用。
- 已验证运行时证据：loadUrl canary、setWebViewClient、历史 SSL callback；配置类 Hook 多数只验证了安装，不能写成运行时配置命中。
- Finding 已能引用静态/动态工件，但攻击路径主要由固定规则生成。

## 缺失与问题

1. `planning.js` 通过 API 列表、源码字符串和 Manifest 条件生成固定攻击路径，没有调用大模型。
2. `validation.js` 同时做证据检查和漏洞状态判断，普通规则直接产出 VULNERABLE，职责混淆。
3. `SKILL.md` 是检测知识清单，缺少 Source→约束→Sink→前提→补证→结论的可执行方法论。
4. 旧模板是一组扁平 ID，没有统一版本、category、参数 Schema、结构化证据和安全约束；H02/H04/H07/H08 不完整。
5. Canary 曾允许 URL 规范化后的部分匹配，不符合本次严格唯一匹配要求。
6. Activity 以 exported/intent-filter 判断后与 ADB 触发混合，需将 Manifest 外部可达性和测试触发能力拆成独立事实。
7. SSL 仅用源码包含 proceed/无 cancel 字符串，缺少同方法 descriptor、cancel 对照和控制流模型审查。
8. MCP 前缀在 `mcp.js` 和 harness 分别硬编码；当前 `.pi/mcp.json` 还缺 Frida 项目配置。
9. `run-pi.sh` 的 `exec` 使 EXIT trap 不会执行，临时凭证清理不可靠。

## 需要修改的文件

- Planner/协议：`planner.js`、`planning.js`、新增模型客户端与 JSON Schema。
- 证据/分析：`validation.js` 改为客观 Evidence Validator，新增 Finding Analyzer。
- 模板/执行：`hook-templates.json`、`dynamic.js`、`static-analysis.js`。
- 方法论：`skills/android-webview/SKILL.md`。
- 集成：`mcp.js`、`.pi/mcp.json`、live harness、`run-pi.sh`。
- 测试/文档：`tests/`、架构、Planner、模板、验收文档。

## 直接复用，不重写

`artifacts.js`、`session-runner.js`、`src/android_appsec/` 的 Lease/ADB/进程实现、Frida attach/hook/messages/evidence 主流程、ASC 查询与原始工件、历史有效测试和真实 run。

## 已核对的真实工具/API

Pi 1.12.0 支持 `ctx.modelRegistry.complete(ctx.model, context, options)`。MCP 实际短工具名与此前审计一致，完整注册名由 Pi 按 server 名规范化，改为从 `ctx.tools`/harness 注册表动态解析，不再分别猜前缀。
