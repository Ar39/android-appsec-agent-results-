# Executor Fixture 真实设备测试

本 run 不调用 LLM，不生成漏洞结论。它只验证新模板执行与客观证据。

```json
[
  {
    "probe_id": "probe_001",
    "facts": {
      "run_match": true,
      "trigger_success": true,
      "required_hooks_installed": true,
      "target_process_match": true,
      "target_path_reached": true,
      "valid_invocation_count": 1,
      "manifest_reachability": "PUBLIC",
      "adb_trigger_is_not_external_reachability": true,
      "canary_status": "MATCHED",
      "execution_blocked": false,
      "coverage_complete": false
    },
    "canary": "MATCHED",
    "conflicts": []
  },
  {
    "probe_id": "probe_002",
    "facts": {
      "run_match": true,
      "trigger_success": true,
      "required_hooks_installed": true,
      "target_process_match": true,
      "target_path_reached": true,
      "valid_invocation_count": 1,
      "manifest_reachability": "PUBLIC",
      "adb_trigger_is_not_external_reachability": true,
      "canary_status": "MISMATCHED",
      "execution_blocked": false,
      "coverage_complete": false
    },
    "canary": "MISMATCHED",
    "conflicts": []
  },
  {
    "probe_id": "probe_003",
    "facts": {
      "run_match": true,
      "trigger_success": true,
      "required_hooks_installed": true,
      "target_process_match": true,
      "target_path_reached": false,
      "valid_invocation_count": 0,
      "manifest_reachability": "PUBLIC",
      "adb_trigger_is_not_external_reachability": true,
      "canary_status": "NOT_REQUIRED",
      "execution_blocked": false,
      "coverage_complete": false
    },
    "canary": "NOT_REQUIRED",
    "conflicts": []
  }
]
```
