# WT-006 External Intent Runtime Verification

执行日期：2026-12-31（设备本地时间日志为 CST，UTC 工件时间为 Z）。

## 结果

**`CONFIRMED_EXTERNAL_PRIVATE_ACTIVITY_LAUNCH`：外部测试程序不能直接启动 `PrivateActivity`，但可以通过 `WebView2Activity.extra_intent` 使 InsecureShop 以自身 UID 启动并显示该非导出 Activity。**

这是对 **Access to Protected Components / Intent Redirection 安全边界** 的直接运行证明。建议 WT-006 审计结论升级为 `VULNERABLE`，动态为 `CONFIRMED_EXTERNAL_PRIVATE_ACTIVITY_LAUNCH`；本报告没有修改正式 Ground Truth。

范围限制：本轮没有安装 Frida Hook，也未直接观察 `PrivateActivity.loadUrl(canary)`。因此，**已确认的是受保护组件被实际启动，不额外声称 URL sink 已被动态证明**。测试程序源和固定 DEX 仍提供 URL extra→loadUrl 的静态路径。

## 身份与环境

| 项目 | 值 |
|---|---|
| 目标 Package | `com.insecureshop` |
| 目标 APK SHA256 | `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd` |
| 设备 | Pixel 4 XL，serial `9B071FFBA005TL` |
| Android | 测试程序在设备上输出 `WT006_PROBE: 13` |
| 外部调用方 Package | `com.wt006.externalprobe` |
| 外部调用方 APK SHA256 | `551a275177665c5d0a3ab75d571526ffc67f4716aa5f17cb31df5ebefcc37876` |
| Run / session | `wt006_20261231T015031Z` / `session_3267d40879862897` |
| 目标 APK 修改 | 无；未重装、未重打包、未改 exported |
| 测试程序清理 | 测试结束后 `adb uninstall com.wt006.externalprobe` 返回 `Success` |

外部调用方源、Manifest 和已安装的二进制副本位于 `external-probe/`。其 MainActivity 仅执行本报告的三步对照，不包含目标 APK 代码。

## 时序与客观日志

完整过滤日志：`logcat-wt006-20261231T015031Z.txt`。日志采集标签为 `WT006_PROBE`、`ActivityTaskManager`、`ActivityManager`，未使用自定义 Frida 脚本。

### 1. 负向控制：不同 UID 直接启动 PrivateActivity

测试程序 UID 为 10298，目标 InsecureShop UID 为 10292：

```text
12-31 09:53:06.735 ... WT006_PROBE: DIRECT_NEGATIVE_START canary=wt006-direct-negative-20261231T015031Z
12-31 09:53:06.736 ... ActivityTaskManager: START u0 {cmp=com.insecureshop/.PrivateActivity (has extras)} from uid 10298
12-31 09:53:06.736 ... ActivityTaskManager: Permission Denial: ... not exported from uid 10292
12-31 09:53:06.737 ... WT006_PROBE: DIRECT_NEGATIVE_REJECTED_SECURITY
12-31 09:53:06.737 ... WT006_PROBE: java.lang.SecurityException: Permission Denial: ... not exported from uid 10292
```

结论：系统确实对直接跨 UID 启动执行 `exported=false` 限制，负向控制有效。

### 2. 正常对照：WebView2Activity 只接收普通 url string extra

```text
12-31 09:53:08.739 ... WT006_PROBE: CONTROL_NO_EXTRA_START canary=wt006-no-nested-control-20261231T015031Z
12-31 09:53:08.741 ... ActivityTaskManager: START u0 {act=com.insecureshop.action.WEBVIEW cmp=com.insecureshop/.WebView2Activity (has extras)} from uid 10298
12-31 09:53:08.749 ... WT006_PROBE: CONTROL_NO_EXTRA_STARTACTIVITY_RETURNED
12-31 09:53:08.944 ... ActivityTaskManager: Displayed com.insecureshop/.WebView2Activity: +200ms
```

结论：外部调用方可以到达 WebView2Activity；无嵌套 Intent 时进入正常 WebView2 分支。

### 3. 正向测试：extra_intent 显式指向 PrivateActivity

```text
12-31 09:53:13.753 ... WT006_PROBE: NESTED_POSITIVE_START canary=wt006-nested-private-20261231T015031Z
12-31 09:53:13.759 ... ActivityTaskManager: START u0 {act=com.insecureshop.action.WEBVIEW cmp=com.insecureshop/.WebView2Activity (has extras)} from uid 10298
12-31 09:53:13.774 ... WT006_PROBE: NESTED_POSITIVE_OUTER_STARTACTIVITY_RETURNED_NOT_TARGET_PROOF
12-31 09:53:13.797 ... ActivityTaskManager: START u0 {cmp=com.insecureshop/.PrivateActivity (has extras)} from uid 10292
12-31 09:53:13.866 ... ActivityTaskManager: Displayed com.insecureshop/.PrivateActivity: +108ms
12-31 09:53:19.775 ... WT006_PROBE: PROBE_SEQUENCE_COMPLETE nonce=wt006-20261231T015031Z
```

决定性差异：

- 直接负向调用：`PrivateActivity` 请求来自 **UID 10298**，被 **UID 10292** 的非导出限制拒绝。
- 嵌套正向调用：外层 WebView2 请求来自 **UID 10298**；随后 PrivateActivity 请求来自 **UID 10292**，并且系统记录 `Displayed`。
- 这排除了“外部调用者本来就能直接启动 PrivateActivity”的解释，证明 WebView2Activity 在目标 UID 下执行了转发。

## 构建、安装和触发命令

首次构建使用不存在的主题资源而失败，错误为 `resource android:style/Theme.Material.NoTitleBar not found`；该失败 APK 未生成、未安装。移除主题属性后成功执行：

```bash
apktool b /tmp/wt006-external-probe -o /tmp/wt006-external-probe-unsigned.apk
jarsigner -keystore /tmp/wt006-probe.keystore \
  -storepass wt006probe -keypass wt006probe \
  -signedJar /tmp/wt006-external-probe-signed.apk \
  /tmp/wt006-external-probe-unsigned.apk wt006
jarsigner -verify -verbose -certs /tmp/wt006-external-probe-signed.apk
adb -s 9B071FFBA005TL install -r /tmp/wt006-external-probe-signed.apk
# Performing Streamed Install
# Success
```

使用项目现有确定性 `session-trigger`，未运行 Pi：

```bash
.venv/bin/python src/android_appsec/cli.py acquire \
  --runs-root benchmark/known-vulnerabilities/evidence/wt006/runtime \
  --run-id wt006_20261231T015031Z \
  --device-serial 9B071FFBA005TL \
  --package com.wt006.externalprobe --lease-seconds 300

.venv/bin/python src/android_appsec/cli.py trigger \
  --runs-root benchmark/known-vulnerabilities/evidence/wt006/runtime \
  --run-id wt006_20261231T015031Z \
  --device-serial 9B071FFBA005TL \
  --session-id "$SESSION_ID" --lease-token "$LEASE_TOKEN" \
  --fencing-token "$FENCING_TOKEN" \
  --package com.wt006.externalprobe \
  --spec-json '{"type":"activity","activity":"com.wt006.externalprobe.MainActivity"}'
```

真实 Trigger 返回：

```text
adb_exit_code=0
Status: ok
LaunchState: COLD
Activity: com.wt006.externalprobe/.MainActivity
stderr=""
```

完整 JSON 位于 `runtime/acquire-output.json` 和 `runtime/trigger-output.json`。

## Logcat、释放与清理命令

```bash
adb -s 9B071FFBA005TL logcat -d -v threadtime \
  'WT006_PROBE:I' 'ActivityTaskManager:I' 'ActivityManager:I' '*:S' \
  > benchmark/known-vulnerabilities/evidence/wt006/logcat-wt006-20261231T015031Z.txt

.venv/bin/python src/android_appsec/cli.py release \
  --runs-root benchmark/known-vulnerabilities/evidence/wt006/runtime \
  --run-id wt006_20261231T015031Z \
  --device-serial 9B071FFBA005TL \
  --session-id "$SESSION_ID" --lease-token "$LEASE_TOKEN" \
  --fencing-token "$FENCING_TOKEN"

adb -s 9B071FFBA005TL uninstall com.wt006.externalprobe
# Success
```

首次 release 调用遗漏必填 fencing token，CLI 返回 usage error；补齐后成功，最终 `release-output.json` 中 `state=released`。

## 证据结论

| 证据层 | 结果 |
|---|---|
| 实现存在 | `getParcelableExtra("extra_intent") → startActivity`，无目标限制 |
| 攻击者输入可控 | 不同 UID 测试程序实际构造并发送外层/嵌套 Intent |
| 外部入口触发 | WebView2Activity 由 UID 10298 启动 |
| 目标边界触发 | PrivateActivity 随后由 UID 10292 启动并 Displayed |
| 负向控制 | 同一外部 UID 直接启动 PrivateActivity 被 SecurityException 拒绝 |
| 安全影响 | **跨非导出组件边界启动已确认** |
| 未覆盖 | 未直接 Hook `PrivateActivity.loadUrl(canary)`，不声称该 sink 已动态验证 |

**建议：WT-006 审计结论升级为 `VULNERABLE`；正式 Ground Truth 的修改仍需 Benchmark owner 独立接受。**
