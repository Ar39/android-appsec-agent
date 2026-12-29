# WebView 检测方法

可执行方法论位于 `skills/android-webview/SKILL.md`，由 LLM Planner 和 Finding Analyzer 共同使用，覆盖：

- 配置、Bridge、URL/导航、Intent/DeepLink、SSL、Client、文件资源和 JavaScript 执行。
- Source → 处理/约束 → Sink → 攻击前提 → 安全影响。
- Manifest 可达性与 ADB 测试触发能力分离。
- H01–H08 模板选择、唯一 Canary、证据分层和有限补证。
- 配置/API/Hook 命中不直接等于漏洞，未命中不等于安全，NOT_VULNERABLE 需要反证和完整覆盖。

代码不会复制这套推理规则：Planning 只执行协议与权限约束，Evidence Validator 只验证客观事实，Finding Analyzer 负责安全分析。
