# 运行未完成

- 阶段：S0
- 状态：blocked
- 错误：Error: devices -l failed (1): * daemon not running; starting now at tcp:5037
ADB server didn't ACK
Full server startup log: /var/folders/zp/09w4tcls5x3g1vmjqjfwkk300000gn/T//adb.501.log
Server had pid: 88195
--- adb starting (pid 88195) ---
12-29 13:46:05.918 88195 11373799 I adb     : main.cpp:66 Android Debug Bridge version 1.0.41
12-29 13:46:05.918 88195 11373799 I adb     : main.cpp:66 Version 36.0.0-13206524
12-29 13:46:05.918 88195 11373799 I adb     : main.cpp:66 Installed as /usr/local/bin/adb
12-29 13:46:05.918 88195 11373799 I adb     : main.cpp:66 Running on Darwin 24.4.0 (x86_64)
12-29 13:46:05.918 88195 11373799 I adb     : main.cpp:66 
12-29 13:46:06.484 88195 11373799 F adb     : main.cpp:167 could not install *smartsocket* listener: Operation not permitted

* failed to start daemon
adb: failed to check server version: cannot connect to daemon

不得将本次运行解释为动态测试或模型分析通过。

# Android WebView 安全测试报告

- **Run ID**: `run_20261229T054604Z_07baa568`
- **目标**: `com.insecureshop`
- **APK SHA256**: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- **设备**: `9B071FFBA005TL`
- **Run 状态**: `blocked`
- **创建时间**: 2026-12-29T05:46:04.311Z

## 结论概览

| 状态 | 数量 |
|---|---:|
| VULNERABLE | 0 |
| NOT_VULNERABLE | 0 |
| INCONCLUSIVE | 0 |
| BLOCKED | 1 |
| NOT_REACHED | 0 |

> Hook 未命中不等于安全。INCONCLUSIVE、BLOCKED 和 NOT_REACHED 均需要后续人工或其他路径验证。

## Findings

### finding_001: WebView 分析在 S0 受阻

- **类型**: webview_analysis_coverage
- **状态**: **BLOCKED**
- **严重度 / 置信度**: INFO / LOW
- **组件**: `com.insecureshop`

工作流未能完成大模型攻击面或 Finding 分析；这不是目标 APK 安全或不安全的结论。

**攻击路径**: Not analyzed

**验证步骤**
- 检查 manifest、模型调用工件和阶段错误

**静态证据**
- 无

**动态证据**
- 本次无可确认动态命中

**反证**
- 无充分反证

**覆盖条件**
- 未形成完整覆盖

**限制**
- Error: devices -l failed (1): * daemon not running; starting now at tcp:5037
ADB server didn't ACK
Full server startup log: /var/folders/zp/09w4tcls5x3g1vmjqjfwkk300000gn/T//adb.501.log
Server had pid: 88195
--- adb starting (pid 88195) ---
12-29 13:46:05.918 88195 11373799 I adb     : main.cpp:66 Android Debug Bridge version 1.0.41
12-29 13:46:05.918 88195 11373799 I adb     : main.cpp:66 Version 36.0.0-13206524
12-29 13:46:05.918 88195 11373799 I adb     : main.cpp:66 Installed as /usr/local/bin/adb
12-29 13:46:05.918 88195 11373799 I adb     : main.cpp:66 Running on Darwin 24.4.0 (x86_64)
12-29 13:46:05.918 88195 11373799 I adb     : main.cpp:66 
12-29 13:46:06.484 88195 11373799 F adb     : main.cpp:167 could not install *smartsocket* listener: Operation not permitted

* failed to start daemon
adb: failed to check server version: cannot connect to daemon

**缺失证据**
- 可用的模型分析结果及后续证据

## Probe 覆盖

| Probe | 目标 | 触发 | Hook | 消息数 | 进程变化 | 结果 |
|---|---|---|---|---:|---|---|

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
