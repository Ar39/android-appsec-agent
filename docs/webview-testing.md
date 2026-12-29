# WebView 测试规则

详见 `skills/android-webview/SKILL.md`（运行时可自动发现）与 `extensions/android-appsec/hook-templates.json`（可审查模板）。

V1 当前形成三类 Finding：

1. **不可信 URL 加载**：静态 Intent/DeepLink 来源和 loadUrl 调用点 + 运行时 canary URL 命中才确认。
2. **SSL 错误绕过**：无条件 proceed 且 client 注册关系成立可确认；未触发证书错误只表示动态未覆盖。
3. **file URL 配置**：危险布尔配置只记 INCONCLUSIVE，需另行证明 file:// 内容可控、JS/跨域读取和数据流出条件。

JavaScript 启用、addJavascriptInterface、file/content access、mixed content、shouldOverrideUrlLoading 等保留静态观察；无直接 DEX 引用不等于不存在反射或动态代码。未覆盖的非导出组件、renderer 进程、复杂登录和 UI 路径必须写入限制。
