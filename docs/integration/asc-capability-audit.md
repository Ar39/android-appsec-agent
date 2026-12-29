# ASC MCP 能力审计

- 审计时间：2026-12-28（Asia/Shanghai）
- 客户端：Pi 1.12.0；配置来源 `~/.pi/agent/mcp.json`
- 服务：`asc-mcp` 0.2.0，stdio，Pi 实测状态 `connected`
- 审计对象：`InsecureShop.apk`，SHA256 `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- 原始证据：`evidence/pi-mcp-list.json`、`evidence/mcp-tool-schemas.json`、`evidence/asc-*.json`

## 实测结论

目标 APK 位于当前工作区，而用户级 ASC 配置只允许 `/Users/leefz/apks`。审计调用在不修改第三方源码的前提下，仅为被测服务进程设置 `ASC_MCP_ALLOWED_ROOTS=/Users/leefz/Downloads/android-appsec-agent`。项目运行配置需要包含目标 APK 所在根目录，否则 S0 会 BLOCKED。

| 能力 | 实际工具 | 结果 | 实测返回/限制 |
|---|---|---|---|
| 服务状态/根目录 | `server_status` | PASS | 返回 `open_analyses`、`worker_count`、`allowed_roots`。 |
| 加载 APK | `load_artifact(path)` | PASS | 返回 `analysis_id`、SHA256、DEX/Manifest/archive/signing capabilities。 |
| APK 摘要与包名 | `apk_get_summary(analysis_id)` | PASS | 实测包名 `com.insecureshop`、targetSdk 29、1 个 DEX。 |
| Manifest | `apk_get_manifest(analysis_id, include_xml)` | PASS | 返回组件、权限及解码 XML；WebViewActivity 使用 `insecureshop` scheme。 |
| 类枚举 | `apk_list_classes` | PASS | 实测定位 5 个 WebView 相关类。 |
| 类声明 | `apk_get_class_outline` | UNVERIFIED | 工具及 schema 真实存在，本阶段未单独调用。 |
| 类反编译 | `apk_get_class_source` | PASS | 实测返回 `source` 和 `member_references`；完整代码只存工件。 |
| 方法调用点 | `apk_find_method_references` | PASS | 实测 loadUrl=3 个方法、JS enable=3、universal file URL=3、SSL proceed=1。空结果只表示无直接 DEX 调用点。 |
| 字段引用 | `apk_find_field_references` | UNVERIFIED | 不作为 V1 WebView 闭环前置依赖。 |
| 类型指令 | `apk_find_type_instructions` | UNVERIFIED | — |
| 字符串发现/引用/常量 | `apk_find_string_references`, `apk_search_strings`, `apk_get_string_constants` | UNVERIFIED | — |
| 成员搜索 | `apk_search_members` | UNVERIFIED | — |
| 方法体搜索 | `apk_search_method_bodies` | UNVERIFIED | V1 优先使用符号级引用工具。 |
| 方法反汇编 | `apk_disassemble_method` | PASS | 实测返回 WebViewActivity.onCreate 的 Dalvik 指令。 |
| 类层次 | `apk_get_class_hierarchy` | UNVERIFIED | — |
| 有界调用图 | `apk_get_call_graph` | FAIL | 对 `com.insecureshop.WebViewActivity.onCreate` 实测 `isError=true`：`'list' object has no attribute 'get_class_name'`。不得伪造 call_graph；Planner 写入错误及 UNAVAILABLE。 |
| 归档条目/资源 | `apk_list_entries`, `apk_get_resource_content` | UNVERIFIED | — |
| Native 库/签名 | `apk_list_native_libraries`, `apk_get_signing_info` | UNVERIFIED | 不属于 V1 闭环。 |
| Secrets 扫描 | `apk_scan_secrets` | UNVERIFIED | 不属于 V1 闭环。 |
| APK 对比 | `apk_diff` | UNVERIFIED | 不属于 V1 闭环。 |
| 关闭分析 | `close_artifact` | UNVERIFIED | Planner 在 finally 中调用并记录结果。 |

## 参数与返回契约

所有查询都使用 `load_artifact` 返回的 opaque `analysis_id`。类名支持 Java dotted 或 Dalvik 形式。`apk_find_method_references` 的必要参数为 `analysis_id,class_name`，可选 `method_name,descriptor,fuzzy_class,exact_name,cursor,limit`；成功返回 `hits,total,next_cursor,hint`。工具调用传输成功不等于业务成功，必须检查 MCP `isError`。

完整、未经推测的工具 schema 见 `evidence/mcp-tool-schemas.json`。

## 配置裁剪与缺口

- 对模型仅暴露 Planner 工具，ASC 的 25 个工具保持 Pi `codemode` 可调用，避免无关工具污染模型上下文。
- S1 只使用实际需要的 8 个工具，不执行 secrets、签名、native、diff 等无关扫描。
- `apk_get_call_graph` 当前不可用；V1 用真实调用点、类源码和反汇编建立有限关系，明确标记不能替代完整调用图。
- ASC 空结果不排除反射、动态加载或其他 artifact 中的调用，不能据此判 NOT_VULNERABLE。

## 阶段 F 复测更新

最终 run 再次完成 load/summary/Manifest/classes/references/source/disassembly，且 `close_artifact` 返回成功，故 close 状态更新为 PASS。三个 loadUrl 方法的 `apk_get_call_graph` 仍全部返回相同内部错误，call_graph.json 如实标 UNAVAILABLE。ASC 原始 summary 的 package 和 SHA256 已通过 `scripts/verify_run.py` 与目标 APK 自动比对。
