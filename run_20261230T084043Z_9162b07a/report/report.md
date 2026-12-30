# Android WebView 安全测试报告

- **Run ID**: `run_20261230T084043Z_9162b07a`
- **目标**: `com.insecureshop`
- **APK SHA256**: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- **设备**: `9B071FFBA005TL`
- **Run 状态**: `completed`
- **创建时间**: 2026-12-30T08:40:43.474Z

## 结论概览

| 状态 | 数量 |
|---|---:|
| VULNERABLE | 2 |
| NOT_VULNERABLE | 0 |
| INCONCLUSIVE | 3 |
| BLOCKED | 0 |
| NOT_REACHED | 0 |

> Hook 未命中不等于安全。INCONCLUSIVE、BLOCKED 和 NOT_REACHED 均需要后续人工或其他路径验证。

## 执行覆盖概览

- 已执行 Probes：3/3
- Trigger 成功：3
- Hook 安装成功：3
- 目标路径到达：0
- 目标路径未到达：3

## Findings

### finding_001: 导出的 WebViewActivity 深链可将任意 URL 加载进启用了 JavaScript 的 WebView

- **类型**: WebView 通过导出的 Deep Link 加载任意未校验 URL
- **Finding 状态**: **INCONCLUSIVE**
- **静态确认**: OBSERVED
- **动态覆盖**: PARTIAL_REACHED
- **各 Probe 动态状态**: probe_001=SOURCE_AND_SINK_REACHED/COMPLETED
- **严重度 / 置信度**: MEDIUM / HIGH
- **组件**: `com.insecureshop.WebViewActivity.onCreate -> android.webkit.WebView.loadUrl`

WebViewActivity 通过 VIEW/BROWSABLE intent-filter 对外公开。onCreate 在 path=/web 时直接读取深链 query 参数 url，并在未校验 scheme/host 的情况下传给 WebView.loadUrl；该 WebView 同时启用了 JavaScript 和 setAllowUniversalAccessFromFileURLs(true)。运行时已用唯一 Canary URL 验证外部深链参数可进入 loadUrl。

**攻击路径**: 外部 VIEW Intent data=insecureshop://com.insecureshop/web?url=<attacker URL> -> WebViewActivity.onCreate -> Intent.getData() -> Uri.getQueryParameter("url") -> WebView.loadUrl(url) -> 攻击者页面在启用了 JavaScript 的 WebView 中渲染。

**验证步骤**
- 复核 Manifest 中 WebViewActivity 的 exported 状态和 VIEW/BROWSABLE intent-filter。
- 复核 static_sm_003、static_sm_006、static_sm_056 对应的 onCreate 数据流，确认 query 参数未经过白名单或 scheme 校验直接进入 loadUrl。
- 检查 runtime/probes/probe_001_attempt_0.json 中 dynamic_probe_001_5 的 loadUrl 参数是否与 canary_url 完全一致。
- 确认 source 事件 dynamic_probe_001_4 的 source_value 与 sink 值一致，同时注意 Validator 对 invocation association 的限制。

**静态证据**
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getData: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.net.Uri.getQueryParameter: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.setWebViewClient: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- trigger=success; hooks=installed; manifest_reachability=PUBLIC; process_match=true: `runtime/probes/probe_001_attempt_0.json` → `trigger_status/hook_installations/pid_before/pid_after`
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/27c51a90e09b24c995cec380?run_id=run_20261230T084043Z_9162b07a&probe_id=probe_001&nonce=27c51a90e09b24c995cec380"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[5]`
- android.net.Uri.getQueryParameter(java.lang.String) args=["url"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[4]`
- android.content.Intent.getData() args=[]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[2]`
- android.content.Intent.getData() args=[]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[3]`

**反证**
- 无充分反证

**覆盖条件**
- Manifest/ASC 确认 WebViewActivity 为 PUBLIC 且含 VIEW/BROWSABLE intent-filter。
- 静态调用链确认 Intent.getData() -> Uri.getQueryParameter("url") -> WebView.loadUrl 位于同一 onCreate，且未见 scheme/host 白名单校验。
- 动态 probe_001 在同一 run/process 中触发成功，loadUrl 实参与完整唯一 Canary 严格匹配。
- 未覆盖真实浏览器路由、WebView 页面内 JavaScript 的实际敏感数据影响、file:// 与 javascript: scheme 的利用。

**限制**
- source 与 sink 的 invocation association 未建立，Validator 状态为 INVOCATION_CONTEXT_UNAVAILABLE；现有结论依赖 exact canary match、context association 和静态数据流支持。
- 未观察到 addJavascriptInterface 或 evaluateJavascript，无法仅凭本候选证明敏感数据读取或凭据窃取。
- 未运行时验证 file:// 或 javascript: URL 的实际加载与安全影响。
- ADB 深链触发证明组件可启动，不改变 Manifest 的 PUBLIC 可达性判断，也不等同于真实浏览器路由已验证。
- URL conclusion requires untrusted source evidence, source-to-load association and a cited strict unique Canary match

**缺失证据**
- source 事件与 sink 事件的 per-invocation context association。
- WebView 内 JavaScript 对敏感数据或应用接口的实际可利用影响。
- file:// 或 javascript: scheme 通过该深链进入 loadUrl 的运行时证据。
- 真实浏览器或第三方 App 触发深链的设备端路由验证。

### finding_002: 导出的 WebView2Activity 可将外部 Intent data 或 extras 中的任意 URL 加载进 WebView

- **类型**: 导出的自定义 Action Activity 从 Intent data/extras 加载任意 URL 到 WebView
- **Finding 状态**: **INCONCLUSIVE**
- **静态确认**: OBSERVED
- **动态覆盖**: PARTIAL_REACHED
- **各 Probe 动态状态**: probe_002=SOURCE_AND_SINK_REACHED/COMPLETED
- **严重度 / 置信度**: HIGH / HIGH
- **组件**: `com.insecureshop.WebView2Activity.onCreate -> android.webkit.WebView.loadUrl`

WebView2Activity 通过自定义 action com.insecureshop.action.WEBVIEW 和 BROWSABLE 隐式导出。外部 App 可发送显式或隐式 Intent，其 data、query 参数 url 或 extras url 会在未校验 scheme/host 的情况下进入 WebView.loadUrl；该 WebView 启用了 JavaScript 和 setAllowUniversalAccessFromFileURLs(true)。运行时 probe_002 已确认 Intent data 进入 loadUrl 且参数为完整唯一 Canary URL。

**攻击路径**: 第三方 App 发送 Intent action=com.insecureshop.action.WEBVIEW 且 data=<attacker URL>（或 query/extras 中的 url） -> WebView2Activity.onCreate -> getDataString()/getQueryParameter("url")/getExtras().getString("url") -> WebView.loadUrl(url) -> 攻击者页面在启用了 JavaScript 的 WebView 中渲染。

**验证步骤**
- 复核 Manifest 中 WebView2Activity 的 exported 状态和自定义 action intent-filter。
- 复核 static_sm_002、static_sm_005、static_sm_007、static_sm_054、static_sm_055 对应的 onCreate 分支，确认外部 Intent 输入直接进入 loadUrl。
- 检查 runtime/probes/probe_002_attempt_0.json 中 dynamic_probe_002_3 的 loadUrl 参数是否与 canary_url 完全一致。
- 确认 dynamic_probe_002_1/dynamic_probe_002_2 的 source 事件与 sink 值一致，同时注意 invocation association 限制。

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
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/c0db1c58a4f5328a7f85ed0b?run_id=run_20261230T084043Z_9162b07a&probe_id=probe_002&nonce=c0db1c58a4f5328a7f85ed0b"]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[3]`
- android.content.Intent.getDataString() args=[]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[1]`
- android.content.Intent.getDataString() args=[]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[2]`

**反证**
- 无充分反证

**覆盖条件**
- Manifest/ASC 确认 WebView2Activity 为 PUBLIC，并声明自定义 action com.insecureshop.action.WEBVIEW 与 BROWSABLE。
- 静态调用链确认三条外部输入分支（getDataString、query url、extras url）位于 onCreate 并进入 loadUrl，未见 scheme/host 校验。
- 动态 probe_002 在同一 run/process 中触发成功，loadUrl 实参与完整唯一 Canary 严格匹配。
- 未覆盖 extras url 与 query url 分支的运行时验证，也未覆盖 extra_intent 重定向分支。

**限制**
- source 与 sink 的 invocation association 未建立，Validator 状态为 INVOCATION_CONTEXT_UNAVAILABLE；结论依赖 exact canary match、context association 和静态数据流支持。
- probe_002 仅覆盖 Intent data 分支，未运行时覆盖 extras url 与 query url 分支。
- 未观察到 addJavascriptInterface 或 evaluateJavascript，无法仅凭本候选证明敏感数据读取或凭据窃取。
- WebView2Activity 的 intent-filter 未声明 data scheme，浏览器直接路由 http(s) 链接的能力未验证；本结论主要依赖第三方 App 显式 Intent。
- URL conclusion requires untrusted source evidence, source-to-load association and a cited strict unique Canary match

**缺失证据**
- source 事件与 sink 事件的 per-invocation context association。
- extras url 与 query url 分支的运行时到达证据。
- WebView 内 JavaScript 对敏感数据或应用接口的实际可利用影响。
- 浏览器或其他 App 隐式路由到 WebView2Activity 的完整设备端验证。

### finding_003: CustomWebViewClient.onReceivedSslError 无条件调用 SslErrorHandler.proceed

- **类型**: WebView SSL 错误处理无条件 proceed（中间人可拦截/注入 WebView 流量）
- **Finding 状态**: **VULNERABLE**
- **静态确认**: CONFIRMED
- **动态覆盖**: NOT_REACHED
- **各 Probe 动态状态**: probe_003=NOT_REACHED/COMPLETED
- **严重度 / 置信度**: HIGH / HIGH
- **组件**: `com.insecureshop.util.CustomWebViewClient.onReceivedSslError -> android.webkit.SslErrorHandler.proceed`

WebViewActivity 已注册 CustomWebViewClient，且公开深链可加载外部 HTTPS URL。ASC 方法级 SSL 控制流分析显示 CustomWebViewClient.onReceivedSslError 仅有 null guard，唯一非空路径无条件调用 SslErrorHandler.proceed()，不存在 cancel() 路径。攻击者处于网络路径并出示无效证书时，WebView 会继续加载内容。

**攻击路径**: 公开深链 insecureshop://com.insecureshop/web?url=<attacker HTTPS URL> -> WebViewActivity.onCreate -> 注册 CustomWebViewClient 并 loadUrl -> TLS 握手遇到无效证书 -> onReceivedSslError -> SslErrorHandler.proceed() -> WebView 继续加载攻击者内容。
**Proceed 路径范围**: VALID_NON_NULL_HANDLER

**验证步骤**
- 复核 static_sm_064 的反汇编与控制流，确认 proceed_offsets=[4]、cancel_offsets=[] 且仅有 null guard。
- 复核 static_sm_057 中 setWebViewClient 的 client 注册关系。
- 复核 static_sm_003、static_sm_056 和 dynamic_probe_001_4/dynamic_probe_001_5，确认公开深链可加载外部 HTTPS URL。
- 检查 runtime/probes/probe_003_attempt_0.json，确认无 onReceivedSslError/proceed/cancel 事件，并将该结果作为覆盖限制而非反证。

**静态证据**
- com.insecureshop.util.CustomWebViewClient.onReceivedSslError(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V references android.webkit.SslErrorHandler.proceed: `static/asc/raw/source_com_insecureshop_util_CustomWebViewClient.json` → `com.insecureshop.util.CustomWebViewClient.onReceivedSslError(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.setWebViewClient: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.net.Uri.getQueryParameter: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- trigger=success; hooks=installed; manifest_reachability=PUBLIC; process_match=true: `runtime/probes/probe_003_attempt_0.json` → `trigger_status/hook_installations/pid_before/pid_after`
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/27c51a90e09b24c995cec380?run_id=run_20261230T084043Z_9162b07a&probe_id=probe_001&nonce=27c51a90e09b24c995cec380"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[5]`
- android.net.Uri.getQueryParameter(java.lang.String) args=["url"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[4]`

**反证**
- 无充分反证

**覆盖条件**
- static_sm_064 提供同一 onReceivedSslError 方法的指令级 SSL 控制流证据：唯一非空路径调用 proceed，未发现 cancel。
- static_sm_057 验证 WebViewActivity 实际注册了 CustomWebViewClient。
- probe_001 证明公开 /web 深链可将外部 HTTPS URL 传入 WebViewActivity.loadUrl。
- probe_003 未观察到运行时 SSL 错误回调；未覆盖实际 MITM 网络环境和自签端点可达性。

**限制**
- probe_003 未观察到运行时 SSL 回调或 proceed 调用，无法证明测试设备上自签端点实际触发了证书错误。
- 未实际执行 MITM 或网络路径证书替换，攻击者网络前提仅按静态攻击路径分析。
- 未观察到 SslErrorHandler.cancel() 的运行时对照事件。
- 本结论依赖 ASC 方法级控制流和已验证的 client 注册关系；运行时回调缺失属于覆盖限制，不构成反证。

**缺失证据**
- 运行时 onReceivedSslError 回调被触发的 hook_invocation。
- 运行时 SslErrorHandler.proceed() 被调用且无 cancel() 的同次 SSL 错误证据。
- 实际 MITM 或可达的无效证书端点触发条件。
- 不同证书错误类型（自签、过期、主机名不匹配）的覆盖验证。

### finding_004: WebView2Activity 将外部 extra_intent 直接 startActivity，可重定向启动非导出 PrivateActivity

- **类型**: 导出组件 Intent 重定向（Parcelable extra 直接 startActivity）进入非导出组件
- **Finding 状态**: **VULNERABLE**
- **静态确认**: OBSERVED
- **动态覆盖**: NOT_RUN
- **严重度 / 置信度**: HIGH / MEDIUM
- **组件**: `com.insecureshop.WebView2Activity.onCreate -> startActivity(extra_intent) -> com.insecureshop.PrivateActivity WebView.loadUrl`

WebView2Activity 对外导出，并从 Intent extra 读取 Parcelable "extra_intent" 后直接 startActivity，未校验目标组件或调用方。ASC 已验证 extra_intent 到 startActivity 的 Intent 重定向关系。攻击者可构造嵌套 Intent 指向 android:exported=false 的 PrivateActivity，并通过 url extra 传入任意 URL，利用 WebView2Activity 的同应用身份启动 PrivateActivity，最终进入其启用了 JavaScript 和 universal file access 的 WebView。

**攻击路径**: 第三方 App 发送 Intent action=com.insecureshop.action.WEBVIEW 且 extra_intent=Intent(component=com.insecureshop.PrivateActivity, extra url=<attacker URL>) -> WebView2Activity.onCreate -> getParcelableExtra("extra_intent") -> startActivity(extra_intent) -> PrivateActivity.onCreate -> getStringExtra("url") -> WebView.loadUrl(url)。

**验证步骤**
- 复核 Manifest 中 WebView2Activity 的 PUBLIC 状态和 PrivateActivity 的 exported=false 状态。
- 复核 static_sm_024 与 static_sm_033 的偏移和指令，确认 getParcelableExtra("extra_intent") 后直接 startActivity 且无目标组件校验。
- 复核 static_sm_001、static_sm_012、static_sm_058、static_sm_061，确认 PrivateActivity 读取 url 并加载到启用 JS/file access 的 WebView。
- 如具备支持 Parcelable extra 的触发能力，再验证嵌套 Intent 实际启动 PrivateActivity 及 loadUrl 参数。

**静态证据**
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getParcelableExtra [extra_intent@offset 76 → startActivity@offset 92; verified=true]: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references Activity.startActivity [extra_intent@offset 76 → startActivity@offset 92; verified=true]: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.content.Intent.getStringExtra: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- trigger=success; hooks=installed; manifest_reachability=PUBLIC; process_match=true: `runtime/probes/probe_002_attempt_0.json` → `trigger_status/hook_installations/pid_before/pid_after`

**反证**
- 无充分反证

**覆盖条件**
- Manifest/ASC 确认 WebView2Activity 为 PUBLIC，外部 App 可向其发送 Intent。
- static_sm_024 与 static_sm_033 提供已验证的 extra_intent -> startActivity 重定向关系，且仅有 null guard。
- static_sm_001 与 static_sm_012 表明 PrivateActivity 从 Intent extra 取得 url 后进入 loadUrl。
- 未运行时验证 extra_intent 分支；当前 trigger schema 仅支持字符串 extras，无法构造 Parcelable 嵌套 Intent。

**限制**
- extra_intent 重定向分支未在运行时验证，当前 trigger schema 仅支持 string_extras。
- ASC 对本地 Intent 重定向关系标注了目标组件可控性未由该局部数据流单独建立的限制；本结论结合了 PrivateActivity 静态源码/Manifest 信息。
- 未验证 Android 后台启动限制、调用方前台状态等设备策略对实际利用的影响。
- 未观察到 addJavascriptInterface 或 evaluateJavascript，WebView 内进一步数据窃取未证明。

**缺失证据**
- extra_intent Parcelable 重定向分支的运行时触发与 startActivity 事件。
- 嵌套 Intent 实际启动 PrivateActivity 并进入 loadUrl 的运行时数据流证据。
- 设备策略或调用方状态对重定向启动成功率的影响。
- PrivateActivity WebView 中 JavaScript 对敏感数据的实际利用证据。

### finding_005: 多个 WebView 启用 setAllowUniversalAccessFromFileURLs(true)，但未证明 file:// 可利用路径

- **类型**: WebView setAllowUniversalAccessFromFileURLs(true) 配置风险（file origin 通用访问）
- **Finding 状态**: **INCONCLUSIVE**
- **静态确认**: OBSERVED
- **动态覆盖**: NOT_RUN
- **严重度 / 置信度**: MEDIUM / LOW
- **组件**: `com.insecureshop.WebViewActivity / WebView2Activity / PrivateActivity WebSettings`

ASC 确认 WebViewActivity、WebView2Activity 和 PrivateActivity 均调用 setAllowUniversalAccessFromFileURLs(true) 并启用 JavaScript。外部深链或 Intent 可向这些 WebView 传入未校验 URL，但当前仅有 https Canary 加载证据，未证明攻击者可让 WebView 加载 file:// URL，也未证明存在可执行攻击者脚本的本地文件或敏感 file origin 数据可被读取。

**攻击路径**: 候选路径：外部深链/Intent 传入 file:// URL -> WebView.loadUrl(file URL) -> file origin 页面因 setAllowUniversalAccessFromFileURLs(true) 跨源访问其它 file:// 资源并在 JavaScript 下外发。当前缺少 file:// URL 实际加载与本地攻击者可控脚本文件证据。

**验证步骤**
- 复核 static_sm_061、static_sm_062、static_sm_063 以及 static_sm_058、static_sm_059、static_sm_060 的参数，确认 universal file access 与 JavaScript 均被启用。
- 复核 static_sm_001、static_sm_002、static_sm_003 的 loadUrl 路径是否允许外部输入 file:// scheme。
- 检查 probe_001/probe_002 运行时证据，确认当前仅加载 https Canary，没有 file:// 加载事件。
- 如需判定可利用性，必须补充 file:// URL 实际加载、攻击者可控本地文件内容和跨源读取敏感文件的证据。

**静态证据**
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebSettings.setJavaScriptEnabled: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebViewActivity.json` → `com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_WebView2Activity.json` → `com.insecureshop.WebView2Activity.onCreate(Landroid/os/Bundle;)V`
- com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V references android.webkit.WebView.loadUrl: `static/asc/raw/source_com_insecureshop_PrivateActivity.json` → `com.insecureshop.PrivateActivity.onCreate(Landroid/os/Bundle;)V`

**动态证据**
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/27c51a90e09b24c995cec380?run_id=run_20261230T084043Z_9162b07a&probe_id=probe_001&nonce=27c51a90e09b24c995cec380"]: `runtime/probes/probe_001_attempt_0.json` → `hook_hits[5]`
- android.webkit.WebView.loadUrl(java.lang.String) args=["https://example.com/android-appsec-canary/c0db1c58a4f5328a7f85ed0b?run_id=run_20261230T084043Z_9162b07a&probe_id=probe_002&nonce=c0db1c58a4f5328a7f85ed0b"]: `runtime/probes/probe_002_attempt_0.json` → `hook_hits[3]`

**反证**
- 无充分反证

**覆盖条件**
- 静态确认三个 Activity 均开启 JavaScript 与 setAllowUniversalAccessFromFileURLs(true)。
- 动态确认 WebViewActivity 与 WebView2Activity 可通过外部输入加载 https URL。
- 未覆盖 file:// scheme 通过公开深链或 Intent 进入 loadUrl 的运行时验证。
- 未覆盖设备上存在攻击者可控本地文件并可由 WebView 以 file origin 执行 JavaScript 的条件。

**限制**
- 配置风险不等于可利用漏洞；当前缺少 file:// URL 的运行时加载证据。
- 未证明设备上存在攻击者可控且能被 WebView 执行的本地文件。
- 未观察到 addJavascriptInterface 或 evaluateJavascript 等 JS 桥，file origin 跨源访问的实际数据外泄路径未证明。
- PrivateActivity 为 android:exported=false，其外部可达性依赖 Intent 重定向候选，未单独动态验证。

**缺失证据**
- 通过公开深链或 Intent 将 file:// URL 传入 WebView.loadUrl 的运行时证据。
- 攻击者可控本地文件中包含可执行 JavaScript 的设备端证据。
- file origin 跨源读取敏感文件或 content 的实际数据和影响证据。
- 与 Local file access/universal access 相关的端到端利用链验证。

## Probe 覆盖

| Probe | 已执行 | Trigger | Hook | 目标路径 | 执行结果 | 进程变化 |
|---|---|---|---|---|---|---|
| probe_001 | EXECUTED | success | installed | NOT_REACHED | REACHED | false |
| probe_002 | EXECUTED | success | installed | NOT_REACHED | REACHED | false |
| probe_003 | EXECUTED | success | installed | NOT_REACHED | NOT_REACHED | false |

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
