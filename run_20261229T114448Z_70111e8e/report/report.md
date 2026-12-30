# Android WebView 安全测试报告

- **Run ID**: `run_20261229T114448Z_70111e8e`
- **目标**: `com.insecureshop`
- **APK SHA256**: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- **设备**: `9B071FFBA005TL`
- **Run 状态**: `blocked`
- **创建时间**: 2026-12-29T11:44:48.429Z

## 结论概览

| 状态 | 数量 |
|---|---:|
| VULNERABLE | 0 |
| NOT_VULNERABLE | 0 |
| INCONCLUSIVE | 0 |
| BLOCKED | 5 |
| NOT_REACHED | 0 |

> Hook 未命中不等于安全。INCONCLUSIVE、BLOCKED 和 NOT_REACHED 均需要后续人工或其他路径验证。

## Findings

### finding_001: Unsafe WebView URL loading from deep link: com.insecureshop.WebViewActivity

- **类型**: Unsafe WebView URL loading from deep link
- **状态**: **BLOCKED**
- **严重度 / 置信度**: INFO / LOW
- **组件**: `com.insecureshop.WebViewActivity`

Finding Analyzer 或执行环境受阻，不能形成漏洞结论。

**攻击路径**: An external app or browser launches insecureshop://com.insecureshop/web?url=<attacker-controlled URL>. The exported WebViewActivity matches the VIEW/BROWSABLE filter, obtains Intent data, takes the /web branch, extracts the url query parameter, and calls loadUrl. The /web branch has no host allowlist; the separate /webview branch has only an endsWith check. Loaded content runs in a WebView with JavaScript and universal file-origin access enabled.

**验证步骤**
- 查看候选攻击路径、Evidence Validator 和 missing_evidence

**静态证据**
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getData: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.net.Uri.getQueryParameter: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.setWebViewClient: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- android.content.Intent.getData() args=[]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[2]`
- android.content.Intent.getData() args=[]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[3]`
- android.net.Uri.getQueryParameter(java.lang.String) args=["url"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[4]`
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/b71b8d49deba36407b51b653?run_id=run_20261229T114448Z_70111e8e&probe_id=probe_001&nonce=b71b8d49deba36407b51b653"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[5]`

**反证**
- 无充分反证

**覆盖条件**
- 未形成完整覆盖

**限制**
- Error: Request was aborted

**缺失证据**
- 有效的 Finding Analyzer 结论及未覆盖条件

### finding_002: Unsafe WebView URL loading from exported Intent: com.insecureshop.WebView2Activity

- **类型**: Unsafe WebView URL loading from exported Intent
- **状态**: **BLOCKED**
- **严重度 / 置信度**: INFO / LOW
- **组件**: `com.insecureshop.WebView2Activity`

Finding Analyzer 或执行环境受阻，不能形成漏洞结论。

**攻击路径**: An external app explicitly starts exported WebView2Activity with action com.insecureshop.action.WEBVIEW and sets Intent data or a string extra named url. WebView2Activity extracts the value and calls loadUrl without scheme or host validation. The loaded page runs in a JavaScript-enabled WebView with universal file URL access enabled.

**验证步骤**
- 查看候选攻击路径、Evidence Validator 和 missing_evidence

**静态证据**
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getData: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getDataString: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.os.Bundle.getString: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.net.Uri.getQueryParameter: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- android.os.Bundle.getString(java.lang.String) args=["url"]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[1]`
- android.os.Bundle.getString(java.lang.String) args=["url"]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[2]`
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/5f93d2c06577df785ac6afe3?run_id=run_20261229T114448Z_70111e8e"]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[3]`

**反证**
- 无充分反证

**覆盖条件**
- 未形成完整覆盖

**限制**
- Error: Request was aborted

**缺失证据**
- 有效的 Finding Analyzer 结论及未覆盖条件

### finding_003: SSL certificate validation bypass in WebViewClient: com.insecureshop.util.CustomWebViewClient / com.insecureshop.WebViewActivity

- **类型**: SSL certificate validation bypass in WebViewClient
- **状态**: **BLOCKED**
- **严重度 / 置信度**: INFO / LOW
- **组件**: `com.insecureshop.util.CustomWebViewClient / com.insecureshop.WebViewActivity`

Finding Analyzer 或执行环境受阻，不能形成漏洞结论。

**攻击路径**: The exported WebViewActivity loads an HTTPS URL from the deep-link url parameter. When certificate validation fails, Android invokes CustomWebViewClient.onReceivedSslError. The method checks only that the handler is non-null and then unconditionally calls proceed(), accepting the invalid certificate and continuing navigation. With JavaScript enabled, a MITM or server presenting an invalid certificate can serve active content into the WebView context.

**验证步骤**
- 查看候选攻击路径、Evidence Validator 和 missing_evidence

**静态证据**
- com.insecureshop.util.CustomWebViewClient.onReceivedSslError(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V references android.webkit.SslErrorHandler.proceed: `static/asc/raw/source_com_insecureshop_util_CustomWebViewClient.json` → `com.insecureshop.util.CustomWebViewClient.onReceivedSslError(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.setWebViewClient: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getData: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.net.Uri.getQueryParameter: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- 本次无可确认动态命中

**反证**
- 无充分反证

**覆盖条件**
- 未形成完整覆盖

**限制**
- Error: Request was aborted

**缺失证据**
- 有效的 Finding Analyzer 结论及未覆盖条件

### finding_004: Intent redirection to non-exported WebView activity: com.insecureshop.WebView2Activity -> com.insecureshop.PrivateActivity

- **类型**: Intent redirection to non-exported WebView activity
- **状态**: **BLOCKED**
- **严重度 / 置信度**: INFO / LOW
- **组件**: `com.insecureshop.WebView2Activity -> com.insecureshop.PrivateActivity`

Finding Analyzer 或执行环境受阻，不能形成漏洞结论。

**攻击路径**: An external app launches exported WebView2Activity with a nested Parcelable Intent in extra_intent. The nested Intent explicitly targets com.insecureshop.PrivateActivity and supplies string extra url set to an attacker URL. WebView2Activity executes startActivity under the app's identity, bypassing PrivateActivity's exported=false restriction. PrivateActivity then loads the supplied URL in a JavaScript-enabled WebView with universal file URL access enabled.

**验证步骤**
- 查看候选攻击路径、Evidence Validator 和 missing_evidence

**静态证据**
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getStringExtra: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- 本次无可确认动态命中

**反证**
- 无充分反证

**覆盖条件**
- 未形成完整覆盖

**限制**
- Error: Request was aborted

**缺失证据**
- 有效的 Finding Analyzer 结论及未覆盖条件

### finding_005: Universal file URL access with JavaScript in WebView: com.insecureshop.WebViewActivity

- **类型**: Universal file URL access with JavaScript in WebView
- **状态**: **BLOCKED**
- **严重度 / 置信度**: INFO / LOW
- **组件**: `com.insecureshop.WebViewActivity`

Finding Analyzer 或执行环境受阻，不能形成漏洞结论。

**攻击路径**: An external deep link insecureshop://com.insecureshop/web?url=file:///<path> causes WebViewActivity to load a local file with file origin while universal file URL access and JavaScript are enabled. If the loaded file contains attacker-influenced active content or useful local content, script under the file origin may attempt to read local resources and exfiltrate them. Impact depends on existence and readability of an attacker-useful file and whether JavaScript executes from that origin.

**验证步骤**
- 查看候选攻击路径、Evidence Validator 和 missing_evidence

**静态证据**
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getData: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.net.Uri.getQueryParameter: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- android.webkit.WebView.loadUrl(java.lang.String) args=["file:///system/etc/hosts"]: `runtime/probes/probe_004_attempt_0.json` → `hook_hits[1]`

**反证**
- 无充分反证

**覆盖条件**
- 未形成完整覆盖

**限制**
- Error: Request was aborted

**缺失证据**
- 有效的 Finding Analyzer 结论及未覆盖条件

## Probe 覆盖

| Probe | 目标 | 触发 | Hook | 消息数 | 进程变化 | 结果 |
|---|---|---|---|---:|---|---|
| probe_001 | `com.insecureshop.WebViewActivity` | success | installed | 6 | false | REACHED |
| probe_002 | `com.insecureshop.WebView2Activity` | success | installed | 4 | false | REACHED |
| probe_003 | `com.insecureshop.WebViewActivity` | success | installed | 2 | false | NOT_REACHED |
| probe_004 | `com.insecureshop.WebViewActivity` | success | installed | 2 | false | REACHED |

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
