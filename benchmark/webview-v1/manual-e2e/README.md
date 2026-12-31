# Manual Pi E2E Instructions

Codex has not run Pi or any model/detection tools. Perform these steps yourself in your normal model-enabled environment.

```bash
cd /Users/leefz/Downloads/android-appsec-agent
npm run start
```

At the Pi prompt, enter only:

```text
帮我检测这个 APK 的 WebView 漏洞。
```

Do not provide classes, methods, vulnerability categories, Hook names or Probe parameters. If Pi asks which device to use, answer only `9B071FFBA005TL`.

After Pi finishes, archive the actual run:

```bash
mkdir -p ../android-appsec-agent-result/webview-v1/incoming
cp -R "runs/<actual_run_id>" "../android-appsec-agent-result/webview-v1/incoming/"
cp -R runs/pi-sessions "../android-appsec-agent-result/webview-v1/"
```

Return the actual Run ID for independent evidence and Ground Truth review. No evaluation result is claimed before that review.
