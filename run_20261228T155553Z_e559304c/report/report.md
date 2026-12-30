# 运行未完成

- 阶段：S0
- 状态：blocked
- 错误：Error: devices -l failed (1): * daemon not running; starting now at tcp:5037
ADB server didn't ACK
Full server startup log: /var/folders/zp/09w4tcls5x3g1vmjqjfwkk300000gn/T//adb.501.log
Server had pid: 36469
--- adb starting (pid 36469) ---
12-28 23:55:54.675 36469 10560765 I adb     : main.cpp:66 Android Debug Bridge version 1.0.41
12-28 23:55:54.675 36469 10560765 I adb     : main.cpp:66 Version 36.0.0-13206524
12-28 23:55:54.675 36469 10560765 I adb     : main.cpp:66 Installed as /usr/local/bin/adb
12-28 23:55:54.675 36469 10560765 I adb     : main.cpp:66 Running on Darwin 24.4.0 (x86_64)
12-28 23:55:54.675 36469 10560765 I adb     : main.cpp:66 
12-28 23:55:55.237 36469 10560765 F adb     : main.cpp:167 could not install *smartsocket* listener: Operation not permitted

* failed to start daemon
adb: failed to check server version: cannot connect to daemon

不得将本次运行解释为动态测试通过。

# Android WebView 安全测试报告

- **Run ID**: `run_20261228T155553Z_e559304c`
- **目标**: `com.insecureshop`
- **APK SHA256**: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- **设备**: `9B071FFBA005TL`
- **Run 状态**: `blocked`
- **创建时间**: 2026-12-28T15:55:53.275Z

## 结论概览

| 状态 | 数量 |
|---|---:|
| VULNERABLE | 0 |
| NOT_VULNERABLE | 0 |
| INCONCLUSIVE | 0 |
| BLOCKED | 0 |
| NOT_REACHED | 0 |

> Hook 未命中不等于安全。INCONCLUSIVE、BLOCKED 和 NOT_REACHED 均需要后续人工或其他路径验证。

## Findings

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
