# Android WebView 安全测试报告

- **Run ID**: `run_20261229T115206Z_395e3d3a`
- **目标**: `com.insecureshop`
- **APK SHA256**: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- **设备**: `9B071FFBA005TL`
- **Run 状态**: `completed`
- **创建时间**: 2026-12-29T11:52:06.780Z

## 结论概览

| 状态 | 数量 |
|---|---:|
| VULNERABLE | 0 |
| NOT_VULNERABLE | 0 |
| INCONCLUSIVE | 5 |
| BLOCKED | 0 |
| NOT_REACHED | 0 |

> Hook 未命中不等于安全。INCONCLUSIVE、BLOCKED 和 NOT_REACHED 均需要后续人工或其他路径验证。

## Findings

### finding_001: Exported WebViewActivity deeplink can deliver an attacker-influenced URL to WebView.loadUrl

- **类型**: Unvalidated Deep Link URL Load into WebView
- **状态**: **INCONCLUSIVE**
- **严重度 / 置信度**: MEDIUM / MEDIUM
- **组件**: `com.insecureshop.WebViewActivity (WebView.loadUrl)`

WebViewActivity is externally reachable via the VIEW/BROWSABLE deeplink insecureshop://com.insecureshop/web?url=.... Static evidence shows Intent.getData(), Uri.getQueryParameter("url"), and WebView.loadUrl in the same onCreate method, with JavaScript enabled and universal file-URL access enabled. Runtime probe 001 triggered successfully, invoked the source hooks, and observed the exact generated canary URL in WebView.loadUrl. However, the Evidence Validator rejected source-to-sink correlation with CANARY_MISMATCH and INVOCATION_CONTEXT_UNAVAILABLE, so the deeplink-to-loadUrl data flow is not fully validated.

**攻击路径**: External VIEW/BROWSABLE deeplink insecureshop://com.insecureshop/web?url=<attacker URL> -> WebViewActivity.onCreate -> Intent.getData() -> Uri.getQueryParameter("url") -> WebView.loadUrl(url) with setJavaScriptEnabled(true). No scheme/host allowlist is evidenced for the /web branch.

**验证步骤**
- Invoke the exported deeplink with a unique URL canary and observe WebView.loadUrl.
- Confirm Uri.getQueryParameter("url") returns the same canary value in the same run and process.
- Inspect the /web branch for any scheme, host, or content allowlist before loadUrl.
- Confirm setJavaScriptEnabled(true) is applied to the WebView used by the deeplink path.

**静态证据**
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getData: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.net.Uri.getQueryParameter: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- trigger=success; hooks=installed; manifest_reachability=PUBLIC; process_match=true: `runtime/probes/probe_001_attempt_0.json` → `trigger_status/hook_installations/pid_before/pid_after`
- android.content.Intent.getData() args=[]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[2]`
- android.content.Intent.getData() args=[]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[3]`
- android.net.Uri.getQueryParameter(java.lang.String) args=["url"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[4]`
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/36617c9fd6f3f4d1b6c502c2?run_id=run_20261229T115206Z_395e3d3a&probe_id=probe_001&nonce=36617c9fd6f3f4d1b6c502c2"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[5]`

**反证**
- 无充分反证

**覆盖条件**
- The deeplink uses the manifest-declared scheme insecureshop and host com.insecureshop.
- The Intent path is /web and the url query parameter is present.
- WebViewActivity is externally reachable through its VIEW/BROWSABLE intent filter.
- The WebView processes the supplied URL scheme.

**限制**
- The Evidence Validator rejected source/sink correlation with CANARY_MISMATCH and INVOCATION_CONTEXT_UNAVAILABLE despite the exact canary being observed at WebView.loadUrl.
- The /webview suffix-validation branch was not separately tested.
- No JavaScript bridge or evaluateJavascript call site was observed, so direct native-method abuse is not demonstrated.

**缺失证据**
- Validated runtime correlation showing the value returned by Uri.getQueryParameter("url") is the same value passed to WebView.loadUrl.
- Invocation-context evidence resolving the validator's source-sink correlation rejection.
- Runtime confirmation of the /webview branch and any suffix-validation bypass.

### finding_002: Exported WebView2Activity processes Intent URL sources and calls WebView.loadUrl

- **类型**: Unvalidated Intent or Extra URL Load into WebView
- **状态**: **INCONCLUSIVE**
- **严重度 / 置信度**: MEDIUM / LOW
- **组件**: `com.insecureshop.WebView2Activity (WebView.loadUrl)`

WebView2Activity is externally reachable via the custom action com.insecureshop.action.WEBVIEW and reads Intent dataString, Uri query parameter, and the url string extra before calling WebView.loadUrl with JavaScript enabled. Probe 002 triggered WebView2Activity and observed Bundle.getString("url") followed by WebView.loadUrl, but the observed loadUrl value was truncated and did not exactly match the unique generated canary. The strict canary requirement therefore failed.

**攻击路径**: External Intent with action com.insecureshop.action.WEBVIEW -> WebView2Activity.onCreate -> fallback to Bundle.getString("url") -> WebView.loadUrl(url) with setJavaScriptEnabled(true). Runtime probe 002 observed a canary-like URL at loadUrl but not the complete unique canary.

**验证步骤**
- Re-send the WebView2Activity Intent with a unique canary URL and verify the complete value reaches WebView.loadUrl without truncation.
- Inspect Bundle.getString("url") return value and correlate it with the exact loadUrl argument.
- Separately test the dataString and Uri query-parameter branches.
- Confirm whether URL truncation is caused by trigger construction, app parsing, or shell escaping.

**静态证据**
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getData: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getDataString: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.os.Bundle.getString: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.net.Uri.getQueryParameter: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- trigger=success; hooks=installed; manifest_reachability=PUBLIC; process_match=true: `runtime/probes/probe_002_attempt_0.json` → `trigger_status/hook_installations/pid_before/pid_after`
- android.os.Bundle.getString(java.lang.String) args=["url"]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[1]`
- android.os.Bundle.getString(java.lang.String) args=["url"]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[2]`
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/4762581fb588a96d212cd076?run_id=run_20261229T115206Z_395e3d3a"]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[3]`

**反证**
- Observed Canary-like values do not exactly equal the unique expected Canary: https://example.com/android-appsec-canary/4762581fb588a96d212cd076?run_id=run_20261229T115206Z_395e3d3a: `counter_probe_002_canary_mismatch`

**覆盖条件**
- The Intent action matches com.insecureshop.action.WEBVIEW.
- The string extra url is populated and selected after the dataString and query-parameter branches are absent or blank.
- WebView2Activity is externally reachable through its intent filter.

**限制**
- Only the string-extra branch was probed; dataString and query-parameter branches remain untested.
- The exact canary match failed, so attacker-controlled URL loading is not strictly confirmed.
- The Parcelable extra_intent redirection path was not exercised.

**缺失证据**
- An exact unique canary match at WebView.loadUrl for the WebView2Activity Intent extra path.
- Runtime confirmation of the dataString and Uri query-parameter URL branches.
- Explanation and resolution of the observed URL truncation.

### finding_003: CustomWebViewClient unconditionally proceeds through WebView SSL errors

- **类型**: SSL Certificate Validation Bypass in WebView
- **状态**: **INCONCLUSIVE**
- **严重度 / 置信度**: HIGH / HIGH
- **组件**: `com.insecureshop.util.CustomWebViewClient.onReceivedSslError / WebViewActivity WebView`

WebViewActivity registers CustomWebViewClient via setWebViewClient, and CustomWebViewClient.onReceivedSslError has ASC-verified control flow that calls SslErrorHandler.proceed() at offset 4 with no cancel path. The only branch is a null guard on the handler. Because WebViewActivity is externally reachable through its deeplink and can load attacker-influenced HTTPS URLs, an invalid certificate encountered by the WebView will be accepted rather than cancelled.

**攻击路径**: Exported WebViewActivity deeplink -> WebViewActivity.onCreate -> WebView.loadUrl(attacker-influenced HTTPS URL) -> registered CustomWebViewClient -> onReceivedSslError -> SslErrorHandler.proceed() with no SslErrorHandler.cancel() path. An attacker-controlled or intercepted HTTPS endpoint with an invalid certificate can therefore be loaded.

**验证步骤**
- Invoke WebViewActivity with a self-signed HTTPS URL and observe onReceivedSslError.
- Confirm SslErrorHandler.proceed() is invoked and SslErrorHandler.cancel() is not invoked.
- Verify the WebView client registration in WebViewActivity.onCreate.
- Inspect the ASC control flow for onReceivedSslError to confirm no conditional cancel path.

**静态证据**
- com.insecureshop.util.CustomWebViewClient.onReceivedSslError(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V references android.webkit.SslErrorHandler.proceed: `static/asc/raw/source_com_insecureshop_util_CustomWebViewClient.json` → `com.insecureshop.util.CustomWebViewClient.onReceivedSslError(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.setWebViewClient: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getData: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.net.Uri.getQueryParameter: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/36617c9fd6f3f4d1b6c502c2?run_id=run_20261229T115206Z_395e3d3a&probe_id=probe_001&nonce=36617c9fd6f3f4d1b6c502c2"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[5]`
- trigger=success; hooks=installed; manifest_reachability=PUBLIC; process_match=true: `runtime/probes/probe_003_attempt_0.json` → `trigger_status/hook_installations/pid_before/pid_after`

**反证**
- 无充分反证

**覆盖条件**
- WebViewActivity is reached through its exported deeplink or another reachable path.
- The loaded URL is HTTPS and produces an SSL certificate error.
- The SslErrorHandler passed to onReceivedSslError is non-null.
- CustomWebViewClient remains the registered WebViewClient for the WebView.

**限制**
- Probe 003 did not reach the SSL error callback, so runtime proceed behavior was not observed.
- No real man-in-the-middle position or production endpoint interception was demonstrated.
- Runtime callback absence may reflect network or WebView environment behavior rather than a safe SSL implementation.
- SSL conclusion requires resolved unconditional proceed control flow and exact client-class registration evidence

**缺失证据**
- Runtime observation of onReceivedSslError and SslErrorHandler.proceed() for the WebViewActivity WebView.
- Runtime confirmation that SslErrorHandler.cancel() is not invoked for the same SSL error event.

### finding_004: Potential WebView2Activity extra_intent redirection into non-exported PrivateActivity

- **类型**: Intent Redirection to Non-Exported WebView Activity
- **状态**: **INCONCLUSIVE**
- **严重度 / 置信度**: MEDIUM / LOW
- **组件**: `com.insecureshop.PrivateActivity WebView via WebView2Activity.startActivity`

The candidate claims WebView2Activity reads a Parcelable extra_intent and calls startActivity on it, potentially reaching non-exported PrivateActivity with an attacker-controlled url extra. PrivateActivity does load a url string extra into a WebView with JavaScript and universal file-URL access enabled. However, the supplied evidence catalog does not contain direct ASC evidence for getParcelableExtra("extra_intent") or startActivity in WebView2Activity, and no runtime probe exercised a Parcelable nested Intent. The redirection chain is therefore not established.

**攻击路径**: External Intent to exported WebView2Activity -> WebView2Activity.onCreate reads Parcelable extra_intent -> startActivity(nested Intent targeting PrivateActivity) -> PrivateActivity.onCreate reads url string extra -> WebView.loadUrl(url) with JavaScript and universal file access enabled. The getParcelableExtra/startActivity steps and the nested Intent runtime chain are not evidenced in the catalog.

**验证步骤**
- Disassemble WebView2Activity.onCreate to confirm getParcelableExtra("extra_intent") and startActivity on the resulting Intent.
- Craft an external Intent containing a nested Intent for PrivateActivity with a unique url canary.
- Observe PrivateActivity onCreate and WebView.loadUrl in the same run and process.
- Confirm PrivateActivity is not directly exported and that the nested Intent bypasses that restriction.

**静态证据**
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getStringExtra: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- trigger=success; hooks=installed; manifest_reachability=PUBLIC; process_match=true: `runtime/probes/probe_002_attempt_0.json` → `trigger_status/hook_installations/pid_before/pid_after`

**反证**
- 无充分反证

**覆盖条件**
- Attacker can send an Intent to exported WebView2Activity with a Parcelable extra named extra_intent.
- The nested Intent can explicitly target com.insecureshop.PrivateActivity and carry a url string extra.
- WebView2Activity calls startActivity on the attacker-supplied nested Intent without component validation.
- PrivateActivity is present and enabled in the installed APK.

**限制**
- The supplied ASC evidence catalog lacks direct evidence for getParcelableExtra("extra_intent") and startActivity in WebView2Activity.
- The probe trigger schema used here cannot construct a Parcelable nested Intent.
- Direct ADB launch of PrivateActivity would only test internal trigger capability and would not prove external reachability through WebView2Activity.

**缺失证据**
- ASC instruction-level evidence of WebView2Activity reading extra_intent and calling startActivity on it.
- Runtime evidence that a nested Intent from an external caller reaches PrivateActivity.onCreate.
- Runtime confirmation that PrivateActivity's WebView.loadUrl is reached through the nested Intent chain.

### finding_005: Universal file-URL access enabled in exported WebView activities

- **类型**: Potential Local File Access via Universal Access From File URLs
- **状态**: **INCONCLUSIVE**
- **严重度 / 置信度**: MEDIUM / LOW
- **组件**: `com.insecureshop.WebViewActivity, com.insecureshop.WebView2Activity, and com.insecureshop.PrivateActivity WebViewSettings`

WebViewActivity, WebView2Activity, and PrivateActivity reference setAllowUniversalAccessFromFileURLs(true) while loading attacker-influenced URLs. This is a dangerous WebView configuration because a file-origin page could potentially access cross-origin resources under the WebView file-origin model. However, no runtime file:// URL was loaded, no attacker-controlled file-origin HTML document was demonstrated, and no readable sensitive target file or exfiltration path was identified.

**攻击路径**: Attacker causes an exported WebView activity to load an attacker-controlled file:// HTML document -> JavaScript in that file-origin document runs with universal file-URL access -> the document attempts to read cross-origin local resources -> exfiltration. The required file-origin document placement, file URL load, readable target file, and exfiltration are not evidenced.

**验证步骤**
- Place a test HTML document in an app-readable location and load it through the exported WebView path using a file:// URL.
- Observe whether JavaScript executes and whether cross-origin file access is permitted.
- Attempt to read a known sensitive local file and confirm whether exfiltration is possible.
- Repeat on the relevant Android/WebView version to account for file-access defaults.

**静态证据**
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.net.Uri.getQueryParameter: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.os.Bundle.getString: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/36617c9fd6f3f4d1b6c502c2?run_id=run_20261229T115206Z_395e3d3a&probe_id=probe_001&nonce=36617c9fd6f3f4d1b6c502c2"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[5]`
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/4762581fb588a96d212cd076?run_id=run_20261229T115206Z_395e3d3a"]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[3]`

**反证**
- 无充分反证

**覆盖条件**
- Attacker can place or reference an attacker-controlled file:// HTML document readable by the app.
- The device WebView permits the file URL to load and executes JavaScript in that file-origin document.
- A sensitive local file or cross-origin resource is readable from the WebView process.
- The loaded document can exfiltrate the accessed content.

**限制**
- No runtime file:// URL was loaded by the probes.
- No attacker-controlled file-origin HTML document or readable sensitive target file was demonstrated.
- Universal file-URL access configuration alone does not establish a file-read vulnerability.

**缺失证据**
- Runtime observation of a file:// URL loaded into one of the affected WebViews.
- A concrete attacker-controlled file-origin HTML document reachable by the app.
- Evidence of a readable sensitive target file and successful exfiltration.

## Probe 覆盖

| Probe | 目标 | 触发 | Hook | 消息数 | 进程变化 | 结果 |
|---|---|---|---|---:|---|---|
| probe_001 | `com.insecureshop.WebViewActivity` | success | installed | 6 | false | REACHED |
| probe_002 | `com.insecureshop.WebView2Activity` | success | installed | 4 | false | REACHED |
| probe_003 | `com.insecureshop.WebViewActivity` | success | installed | 2 | false | NOT_REACHED |

## 工件追溯

- 静态索引：`static/asc/`
- 探测计划：`plans/probe_plan.json`
- Session/Lease：`runtime/sessions/`
- Probe 原始结果：`runtime/probes/`
- Frida 原始返回：`runtime/frida/`
- Finding 数据：`findings/findings.json`
- Planner 日志：`logs/planner.jsonl`

## 范围限制

V1 只覆盖由静态证据派生的 Activity、DeepLink 和受限 Intent 路径，不执行任意 UI 探索、复杂登录、任意 Frida 脚本或所有 Android 漏洞类型。WebView renderer、动态加载、反射和未触发路径可能未被覆盖。
