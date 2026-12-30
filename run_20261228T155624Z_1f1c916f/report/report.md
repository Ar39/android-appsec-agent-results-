# Android WebView 安全测试报告

- **Run ID**: `run_20261228T155624Z_1f1c916f`
- **目标**: `com.insecureshop`
- **APK SHA256**: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- **设备**: `9B071FFBA005TL`
- **Run 状态**: `blocked`
- **创建时间**: 2026-12-28T15:56:24.465Z

## 结论概览

| 状态 | 数量 |
|---|---:|
| VULNERABLE | 1 |
| NOT_VULNERABLE | 0 |
| INCONCLUSIVE | 3 |
| BLOCKED | 2 |
| NOT_REACHED | 0 |

> Hook 未命中不等于安全。INCONCLUSIVE、BLOCKED 和 NOT_REACHED 均需要后续人工或其他路径验证。

## Findings

### finding_001: 外部输入驱动的 WebView URL 加载：com.insecureshop.WebView2Activity

- **类型**: untrusted_webview_url
- **状态**: **BLOCKED**
- **严重度 / 置信度**: HIGH / LOW
- **组件**: `com.insecureshop.WebView2Activity`

静态分析发现 Intent/DeepLink 到 loadUrl 的候选路径，但本次没有足够运行时证据确认任意 URL 加载。

**验证步骤**
- 使用 intent 触发 com.insecureshop.WebView2Activity
- 触发输入：{"type":"intent","activity":"com.insecureshop.WebView2Activity","action":"com.insecureshop.action.WEBVIEW","allowed_actions":["com.insecureshop.action.WEBVIEW"],"string_extras":{"url":"https://example.com/android-appsec-canary?run_id=run_20261228T155624Z_1f1c916f&probe_id=probe_001"}}
- 本次未捕获到满足成功标准的 loadUrl canary 调用

**静态证据**
- ASC direct loadUrl reference and Intent source context: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- 本次无可确认动态命中

**限制**
- Error: Traceback (most recent call last):
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 201, in <module>
    raise SystemExit(main())
                     ~~~~^^
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 186, in main
    result = execute(args)
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 103, in execute
    candidate = _lease_from_args(args)
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 27, in _lease_from_args
    "session_id": args.session_id,
                  ^^^^^^^^^^^^^^^
AttributeError: 'Namespace' object has no attribute 'session_id'


### finding_002: 外部输入驱动的 WebView URL 加载：com.insecureshop.WebViewActivity

- **类型**: untrusted_webview_url
- **状态**: **BLOCKED**
- **严重度 / 置信度**: HIGH / LOW
- **组件**: `com.insecureshop.WebViewActivity`

静态分析发现 Intent/DeepLink 到 loadUrl 的候选路径，但本次没有足够运行时证据确认任意 URL 加载。

**验证步骤**
- 使用 deeplink 触发 com.insecureshop.WebViewActivity
- 触发输入：{"type":"deeplink","value":"insecureshop://com.insecureshop/web?url=https%3A%2F%2Fexample.com%2Fandroid-appsec-canary%3Frun_id%3Drun_20261228T155624Z_1f1c916f%26probe_id%3Dprobe_002","activity":"com.insecureshop.WebViewActivity","allowed_schemes":["insecureshop"]}
- 本次未捕获到满足成功标准的 loadUrl canary 调用

**静态证据**
- ASC direct loadUrl reference and Intent source context: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- 本次无可确认动态命中

**限制**
- Error: Traceback (most recent call last):
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 201, in <module>
    raise SystemExit(main())
                     ~~~~^^
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 186, in main
    result = execute(args)
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 103, in execute
    candidate = _lease_from_args(args)
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 27, in _lease_from_args
    "session_id": args.session_id,
                  ^^^^^^^^^^^^^^^
AttributeError: 'Namespace' object has no attribute 'session_id'


### finding_003: WebView SSL 错误被忽略：com.insecureshop.util.CustomWebViewClient

- **类型**: webview_ssl_error_bypass
- **状态**: **VULNERABLE**
- **严重度 / 置信度**: HIGH / HIGH
- **组件**: `com.insecureshop.util.CustomWebViewClient`

onReceivedSslError 无条件调用 proceed，且该 WebViewClient 在可达 Activity 中注册；即使本次未触发证书错误，静态代码路径已足以确认不安全处理。

**验证步骤**
- 源码确认 Custom WebViewClient 被注册到 WebView
- 运行时未覆盖有效证书错误回调；未据此反判安全

**静态证据**
- SslErrorHandler.proceed direct reference inside onReceivedSslError: `static/asc/raw/source_com_insecureshop_util_CustomWebViewClient.json` → `com.insecureshop.util.CustomWebViewClient.onReceivedSslError(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V`

**动态证据**
- 本次无可确认动态命中

**限制**
- Error: Traceback (most recent call last):
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 201, in <module>
    raise SystemExit(main())
                     ~~~~^^
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 186, in main
    result = execute(args)
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 103, in execute
    candidate = _lease_from_args(args)
  File "/Users/leefz/Downloads/android-appsec-agent/src/android_appsec/cli.py", line 27, in _lease_from_args
    "session_id": args.session_id,
                  ^^^^^^^^^^^^^^^
AttributeError: 'Namespace' object has no attribute 'session_id'

- SSL error runtime path was not reached; dynamic coverage is incomplete.

### finding_004: WebView file URL 跨域配置需要进一步利用验证：com.insecureshop.PrivateActivity

- **类型**: webview_unsafe_file_url_configuration
- **状态**: **INCONCLUSIVE**
- **严重度 / 置信度**: MEDIUM / LOW
- **组件**: `com.insecureshop.PrivateActivity`

静态代码出现启用 file URL 访问的配置；该配置本身不足以证明数据可被窃取，因此保持 INCONCLUSIVE。

**验证步骤**
- 需要进一步验证攻击者可控 file:// 内容、JS 执行和跨域读取/exfiltration 条件

**静态证据**
- Enabled WebView file URL configuration: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- 本次无可确认动态命中

**限制**
- V1 未执行任意 file:// 利用或数据 exfiltration；危险配置不直接升级为 VULNERABLE。

### finding_005: WebView file URL 跨域配置需要进一步利用验证：com.insecureshop.WebView2Activity

- **类型**: webview_unsafe_file_url_configuration
- **状态**: **INCONCLUSIVE**
- **严重度 / 置信度**: MEDIUM / LOW
- **组件**: `com.insecureshop.WebView2Activity`

静态代码出现启用 file URL 访问的配置；该配置本身不足以证明数据可被窃取，因此保持 INCONCLUSIVE。

**验证步骤**
- 需要进一步验证攻击者可控 file:// 内容、JS 执行和跨域读取/exfiltration 条件

**静态证据**
- Enabled WebView file URL configuration: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- 本次无可确认动态命中

**限制**
- V1 未执行任意 file:// 利用或数据 exfiltration；危险配置不直接升级为 VULNERABLE。

### finding_006: WebView file URL 跨域配置需要进一步利用验证：com.insecureshop.WebViewActivity

- **类型**: webview_unsafe_file_url_configuration
- **状态**: **INCONCLUSIVE**
- **严重度 / 置信度**: MEDIUM / LOW
- **组件**: `com.insecureshop.WebViewActivity`

静态代码出现启用 file URL 访问的配置；该配置本身不足以证明数据可被窃取，因此保持 INCONCLUSIVE。

**验证步骤**
- 需要进一步验证攻击者可控 file:// 内容、JS 执行和跨域读取/exfiltration 条件

**静态证据**
- Enabled WebView file URL configuration: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- 本次无可确认动态命中

**限制**
- V1 未执行任意 file:// 利用或数据 exfiltration；危险配置不直接升级为 VULNERABLE。

## Probe 覆盖

| Probe | 目标 | 触发 | Hook | 消息数 | 进程变化 | 结果 |
|---|---|---|---|---:|---|---|
| probe_001 | `com.insecureshop.WebView2Activity` | blocked | blocked | 0 | false | BLOCKED |
| probe_002 | `com.insecureshop.WebViewActivity` | blocked | blocked | 0 | false | BLOCKED |
| probe_003 | `com.insecureshop.util.CustomWebViewClient` | blocked | blocked | 0 | false | BLOCKED |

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
