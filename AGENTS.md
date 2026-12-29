# Pi Android AppSec Agent

本目录是独立的 Pi Android WebView 安全测试项目，不是网站或 JavaScript 扫描项目。上级目录中与网站爬取、JS 敏感信息或 `report.md` 根目录输出有关的说明不适用于本项目。

用户请求检测 Android APK 的 WebView 安全问题时，使用 `android_webview_test` 工具和 `android-webview` Skill 完成 S0–S4；大模型负责攻击面、Probe Plan 与 Finding 分析，确定性代码只负责执行和客观证据校验。APK/设备可由用户指定；多设备时必须明确 serial。不要调用任意 Frida 自定义脚本、ADB shell、UI 自动探索或其他漏洞平台。

只依据 `runs/<run_id>/` 中的真实 ASC、Frida 和 Session/Trigger 工件陈述结果。无 Hook 命中不能判安全；动态测试未执行不能声称通过。最终引用 `runs/<run_id>/report/report.md`，分别说明 VULNERABLE、INCONCLUSIVE、BLOCKED 和 NOT_REACHED。
