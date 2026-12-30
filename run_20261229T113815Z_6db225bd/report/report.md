# 运行未完成

- 阶段：S2
- 状态：failed
- 错误：Error: Planner output validation failed: $.attack_surface: expected string, got array; $.candidates[0]: missing required finding_candidate_id; $.candidates[0]: missing required vulnerability_type; $.candidates[0]: additional property candidate_id is forbidden; $.candidates[0]: additional property title is forbidden; $.candidates[0].preconditions: expected array, got string; $.candidates[0]: additional property coverage_limitations is forbidden; $.candidates[0]: additional property missing_evidence is forbidden; $.candidates[1]: missing required finding_candidate_id; $.candidates[1]: missing required vulnerability_type; $.candidates[1]: additional property candidate_id is forbidden; $.candidates[1]: additional property title is forbidden; $.candidates[1].preconditions: expected array, got string; $.candidates[1]: additional property coverage_limitations is forbidden; $.candidates[1]: additional property missing_evidence is forbidden; $.candidates[2]: missing required finding_candidate_id; $.candidates[2]: missing required vulnerability_type; $.candidates[2]: additional property candidate_id is forbidden; $.candidates[2]: additional property title is forbidden; $.candidates[2].preconditions: expected array, got string; $.candidates[2]: additional property coverage_limitations is forbidden; $.candidates[2]: additional property missing_evidence is forbidden; $.candidates[3]: missing required finding_candidate_id; $.candidates[3]: missing required vulnerability_type; $.candidates[3]: additional property candidate_id is forbidden; $.candidates[3]: additional property title is forbidden; $.candidates[3].preconditions: expected array, got string; $.candidates[3]: additional property coverage_limitations is forbidden; $.candidates[3]: additional property missing_evidence is forbidden; $.probes[0]: missing required finding_candidate_id; $.probes[0]: missing required attack_surface; $.probes[0]: missing required expected_evidence; $.probes[0]: missing required success_criteria; $.probes[0]: additional property probe_id is forbidden; $.probes[0]: additional property candidate_id is forbidden; $.probes[0].trigger: additional property uri is forbidden; $.probes[0].coverage_limitations: expected array, got string; $.probes[0].preconditions: expected array, got string; $.probes[1]: missing required finding_candidate_id; $.probes[1]: missing required attack_surface; $.probes[1]: missing required expected_evidence; $.probes[1]: missing required success_criteria; $.probes[1]: additional property probe_id is forbidden; $.probes[1]: additional property candidate_id is forbidden; $.probes[1].source_observation: expected object, got string; $.probes[1].trigger: additional property uri is forbidden; $.probes[1].coverage_limitations: expected array, got string; $.probes[1].preconditions: expected array, got string; $.probes[2]: missing required finding_candidate_id; $.probes[2]: missing required attack_surface; $.probes[2]: missing required expected_evidence; $.probes[2]: missing required success_criteria; $.probes[2]: additional property probe_id is forbidden; $.probes[2]: additional property candidate_id is forbidden; $.probes[2].trigger: additional property uri is forbidden; $.probes[2].coverage_limitations: expected array, got string; $.probes[2].preconditions: expected array, got string; $.probes[3]: missing required finding_candidate_id; $.probes[3]: missing required attack_surface; $.probes[3]: missing required expected_evidence; $.probes[3]: missing required success_criteria; $.probes[3]: additional property probe_id is forbidden; $.probes[3]: additional property candidate_id is forbidden; $.probes[3]: additional property static_method_refs is forbidden; $.probes[3].trigger: additional property uri is forbidden; $.probes[3].coverage_limitations: expected array, got string; $.probes[3].preconditions: expected array, got string; $.probes[4]: missing required finding_candidate_id; $.probes[4]: missing required attack_surface; $.probes[4]: missing required expected_evidence; $.probes[4]: missing required success_criteria; $.probes[4]: additional property probe_id is forbidden; $.probes[4]: additional property candidate_id is forbidden; $.probes[4].trigger: additional property component is forbidden; $.probes[4].trigger: additional property extras is forbidden; $.probes[4].coverage_limitations: expected array, got string; $.probes[4].preconditions: expected array, got string; $.probes[5]: missing required finding_candidate_id; $.probes[5]: missing required attack_surface; $.probes[5]: missing required expected_evidence; $.probes[5]: missing required success_criteria; $.probes[5]: additional property probe_id is forbidden; $.probes[5]: additional property candidate_id is forbidden; $.probes[5].source_observation: expected object, got string; $.probes[5].trigger: additional property component is forbidden; $.probes[5].trigger: additional property extras is forbidden; $.probes[5].coverage_limitations: expected array, got string; $.probes[5].preconditions: expected array, got string

不得将本次运行解释为动态测试或模型分析通过。

# Android WebView 安全测试报告

- **Run ID**: `run_20261229T113815Z_6db225bd`
- **目标**: `com.insecureshop`
- **APK SHA256**: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- **设备**: `9B071FFBA005TL`
- **Run 状态**: `failed`
- **创建时间**: 2026-12-29T11:38:15.697Z

## 结论概览

| 状态 | 数量 |
|---|---:|
| VULNERABLE | 0 |
| NOT_VULNERABLE | 0 |
| INCONCLUSIVE | 1 |
| BLOCKED | 0 |
| NOT_REACHED | 0 |

> Hook 未命中不等于安全。INCONCLUSIVE、BLOCKED 和 NOT_REACHED 均需要后续人工或其他路径验证。

## Findings

### finding_001: WebView 分析在 S2 受阻

- **类型**: webview_analysis_coverage
- **状态**: **INCONCLUSIVE**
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
- Error: Planner output validation failed: $.attack_surface: expected string, got array; $.candidates[0]: missing required finding_candidate_id; $.candidates[0]: missing required vulnerability_type; $.candidates[0]: additional property candidate_id is forbidden; $.candidates[0]: additional property title is forbidden; $.candidates[0].preconditions: expected array, got string; $.candidates[0]: additional property coverage_limitations is forbidden; $.candidates[0]: additional property missing_evidence is forbidden; $.candidates[1]: missing required finding_candidate_id; $.candidates[1]: missing required vulnerability_type; $.candidates[1]: additional property candidate_id is forbidden; $.candidates[1]: additional property title is forbidden; $.candidates[1].preconditions: expected array, got string; $.candidates[1]: additional property coverage_limitations is forbidden; $.candidates[1]: additional property missing_evidence is forbidden; $.candidates[2]: missing required finding_candidate_id; $.candidates[2]: missing required vulnerability_type; $.candidates[2]: additional property candidate_id is forbidden; $.candidates[2]: additional property title is forbidden; $.candidates[2].preconditions: expected array, got string; $.candidates[2]: additional property coverage_limitations is forbidden; $.candidates[2]: additional property missing_evidence is forbidden; $.candidates[3]: missing required finding_candidate_id; $.candidates[3]: missing required vulnerability_type; $.candidates[3]: additional property candidate_id is forbidden; $.candidates[3]: additional property title is forbidden; $.candidates[3].preconditions: expected array, got string; $.candidates[3]: additional property coverage_limitations is forbidden; $.candidates[3]: additional property missing_evidence is forbidden; $.probes[0]: missing required finding_candidate_id; $.probes[0]: missing required attack_surface; $.probes[0]: missing required expected_evidence; $.probes[0]: missing required success_criteria; $.probes[0]: additional property probe_id is forbidden; $.probes[0]: additional property candidate_id is forbidden; $.probes[0].trigger: additional property uri is forbidden; $.probes[0].coverage_limitations: expected array, got string; $.probes[0].preconditions: expected array, got string; $.probes[1]: missing required finding_candidate_id; $.probes[1]: missing required attack_surface; $.probes[1]: missing required expected_evidence; $.probes[1]: missing required success_criteria; $.probes[1]: additional property probe_id is forbidden; $.probes[1]: additional property candidate_id is forbidden; $.probes[1].source_observation: expected object, got string; $.probes[1].trigger: additional property uri is forbidden; $.probes[1].coverage_limitations: expected array, got string; $.probes[1].preconditions: expected array, got string; $.probes[2]: missing required finding_candidate_id; $.probes[2]: missing required attack_surface; $.probes[2]: missing required expected_evidence; $.probes[2]: missing required success_criteria; $.probes[2]: additional property probe_id is forbidden; $.probes[2]: additional property candidate_id is forbidden; $.probes[2].trigger: additional property uri is forbidden; $.probes[2].coverage_limitations: expected array, got string; $.probes[2].preconditions: expected array, got string; $.probes[3]: missing required finding_candidate_id; $.probes[3]: missing required attack_surface; $.probes[3]: missing required expected_evidence; $.probes[3]: missing required success_criteria; $.probes[3]: additional property probe_id is forbidden; $.probes[3]: additional property candidate_id is forbidden; $.probes[3]: additional property static_method_refs is forbidden; $.probes[3].trigger: additional property uri is forbidden; $.probes[3].coverage_limitations: expected array, got string; $.probes[3].preconditions: expected array, got string; $.probes[4]: missing required finding_candidate_id; $.probes[4]: missing required attack_surface; $.probes[4]: missing required expected_evidence; $.probes[4]: missing required success_criteria; $.probes[4]: additional property probe_id is forbidden; $.probes[4]: additional property candidate_id is forbidden; $.probes[4].trigger: additional property component is forbidden; $.probes[4].trigger: additional property extras is forbidden; $.probes[4].coverage_limitations: expected array, got string; $.probes[4].preconditions: expected array, got string; $.probes[5]: missing required finding_candidate_id; $.probes[5]: missing required attack_surface; $.probes[5]: missing required expected_evidence; $.probes[5]: missing required success_criteria; $.probes[5]: additional property probe_id is forbidden; $.probes[5]: additional property candidate_id is forbidden; $.probes[5].source_observation: expected object, got string; $.probes[5].trigger: additional property component is forbidden; $.probes[5].trigger: additional property extras is forbidden; $.probes[5].coverage_limitations: expected array, got string; $.probes[5].preconditions: expected array, got string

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
