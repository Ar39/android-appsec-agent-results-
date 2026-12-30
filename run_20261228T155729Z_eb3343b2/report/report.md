# Android WebView 安全测试报告

- **Run ID**: `run_20261228T155729Z_eb3343b2`
- **目标**: `com.insecureshop`
- **APK SHA256**: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- **设备**: `9B071FFBA005TL`
- **Run 状态**: `blocked`
- **创建时间**: 2026-12-28T15:57:29.509Z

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
- 触发输入：{"type":"intent","activity":"com.insecureshop.WebView2Activity","action":"com.insecureshop.action.WEBVIEW","allowed_actions":["com.insecureshop.action.WEBVIEW"],"string_extras":{"url":"https://example.com/android-appsec-canary?run_id=run_20261228T155729Z_eb3343b2&probe_id=probe_001"}}
- 本次未捕获到满足成功标准的 loadUrl canary 调用

**静态证据**
- ASC direct loadUrl reference and Intent source context: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- 本次无可确认动态命中

**限制**
- Error: mcp__frida_mobile_mcp__get_messages: {
  "error": {
    "code": "SESSION_NOT_FOUND",
    "category": "request",
    "message": "Session \"43c7a7f0-8631-4eb7-acc1-a30f2367be9d\" not found.",
    "retryable": false,
    "recovery_actions": [
      {
        "tool": "get_status",
        "reason": "List active sessions"
      }
    ],
    "context": {},
    "evidence_id": "3a5b1573-d55e-4edf-b7c1-f72080d3c7f5"
  }
}
- Frida detach failed: {
  "error": {
    "code": "SESSION_NOT_FOUND",
    "category": "request",
    "message": "Session \"43c7a7f0-8631-4eb7-acc1-a30f2367be9d\" not found.",
    "retryable": false,
    "recovery_actions": [],
    "context": {},
    "evidence_id": "37c8a79b-5320-40d7-bf4a-7d481c7f192f"
  }
}

### finding_002: 外部输入驱动的 WebView URL 加载：com.insecureshop.WebViewActivity

- **类型**: untrusted_webview_url
- **状态**: **BLOCKED**
- **严重度 / 置信度**: HIGH / LOW
- **组件**: `com.insecureshop.WebViewActivity`

静态分析发现 Intent/DeepLink 到 loadUrl 的候选路径，但本次没有足够运行时证据确认任意 URL 加载。

**验证步骤**
- 使用 deeplink 触发 com.insecureshop.WebViewActivity
- 触发输入：{"type":"deeplink","value":"insecureshop://com.insecureshop/web?url=https%3A%2F%2Fexample.com%2Fandroid-appsec-canary%3Frun_id%3Drun_20261228T155729Z_eb3343b2%26probe_id%3Dprobe_002","activity":"com.insecureshop.WebViewActivity","allowed_schemes":["insecureshop"]}
- 本次未捕获到满足成功标准的 loadUrl canary 调用

**静态证据**
- ASC direct loadUrl reference and Intent source context: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- 本次无可确认动态命中

**限制**
- Error: mcp__frida_mobile_mcp__get_messages: {
  "error": {
    "code": "SESSION_NOT_FOUND",
    "category": "request",
    "message": "Session \"ba72f6bf-8e5a-448c-9dea-d3e12b0550c8\" not found.",
    "retryable": false,
    "recovery_actions": [
      {
        "tool": "get_status",
        "reason": "List active sessions"
      }
    ],
    "context": {},
    "evidence_id": "b289af96-64a1-40c3-bb9d-5e6763be3d4d"
  }
}
- Frida detach failed: {
  "error": {
    "code": "SESSION_NOT_FOUND",
    "category": "request",
    "message": "Session \"ba72f6bf-8e5a-448c-9dea-d3e12b0550c8\" not found.",
    "retryable": false,
    "recovery_actions": [],
    "context": {},
    "evidence_id": "ddd26f4a-c0f7-4fa1-8e07-dc5921877fe8"
  }
}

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
- Error: mcp__frida_mobile_mcp__attach_process: {
  "error": {
    "code": "RATE_LIMIT_EXCEEDED",
    "category": "resource",
    "message": "Rate limit exceeded for session. Maximum 5 calls per minute.",
    "retryable": true,
    "remediation": "Wait up to a minute and retry; the limit is 5 session calls per minute.",
    "recovery_actions": [
      {
        "action": "user_intervention",
        "message": "Wait a moment and try again"
      }
    ],
    "context": {
      "tool": "session",
      "limit": 5
    },
    "evidence_id": "95581494-3e61-4829-9097-720416039810"
  }
}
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
| probe_001 | `com.insecureshop.WebView2Activity` | success | installed | 0 | false | BLOCKED |
| probe_002 | `com.insecureshop.WebViewActivity` | success | installed | 0 | false | BLOCKED |
| probe_003 | `com.insecureshop.util.CustomWebViewClient` | not_run | not_installed | 0 | false | BLOCKED |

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
