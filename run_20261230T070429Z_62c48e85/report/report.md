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
      "source_reached": true,
      "sink_reached": true,
      "full_path_reached": false,
      "target_path_reached": false,
      "valid_invocation_count": 2,
      "sink_invocation_count": 1,
      "source_invocation_count": 1,
      "source_sink_confirmed": false,
      "manifest_reachability": "PUBLIC",
      "externally_reachable": true,
      "test_triggerable": true,
      "triggered": true,
      "reachability_evidence": [
        "targetSdkVersion=29 legacy exported default plus an Activity Intent filter",
        "No component/application permission restriction was reported by ASC"
      ],
      "trigger_evidence": [
        {
          "artifact_path": "runtime/probes/probe_001_attempt_0.json",
          "pointer": "trigger_status",
          "planned": true
        }
      ],
      "adb_trigger_is_not_external_reachability": true,
      "canary_status": "MATCHED",
      "execution_blocked": false,
      "coverage_complete": false,
      "url_evidence_states": [
        "URL_LOAD_OBSERVED",
        "UNTRUSTED_URL_SOURCE_IDENTIFIED",
        "CANARY_MATCHED",
        "ATTACK_PATH_UNCONFIRMED"
      ]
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
      "source_reached": true,
      "sink_reached": true,
      "full_path_reached": false,
      "target_path_reached": false,
      "valid_invocation_count": 3,
      "sink_invocation_count": 1,
      "source_invocation_count": 2,
      "source_sink_confirmed": false,
      "manifest_reachability": "PUBLIC",
      "externally_reachable": true,
      "test_triggerable": true,
      "triggered": true,
      "reachability_evidence": [
        "targetSdkVersion=29 legacy exported default plus an Activity Intent filter",
        "No component/application permission restriction was reported by ASC"
      ],
      "trigger_evidence": [
        {
          "artifact_path": "runtime/probes/probe_002_attempt_0.json",
          "pointer": "trigger_status",
          "planned": true
        }
      ],
      "adb_trigger_is_not_external_reachability": true,
      "canary_status": "MATCHED",
      "execution_blocked": false,
      "coverage_complete": false,
      "url_evidence_states": [
        "URL_LOAD_OBSERVED",
        "UNTRUSTED_URL_SOURCE_IDENTIFIED",
        "CANARY_MATCHED",
        "ATTACK_PATH_UNCONFIRMED"
      ]
    },
    "canary": "MATCHED",
    "conflicts": []
  },
  {
    "probe_id": "probe_003",
    "facts": {
      "run_match": true,
      "trigger_success": true,
      "required_hooks_installed": true,
      "target_process_match": true,
      "source_reached": false,
      "sink_reached": false,
      "full_path_reached": false,
      "target_path_reached": false,
      "valid_invocation_count": 0,
      "sink_invocation_count": 0,
      "source_invocation_count": 0,
      "source_sink_confirmed": false,
      "manifest_reachability": "PUBLIC",
      "externally_reachable": true,
      "test_triggerable": true,
      "triggered": true,
      "reachability_evidence": [
        "targetSdkVersion=29 legacy exported default plus an Activity Intent filter",
        "No component/application permission restriction was reported by ASC"
      ],
      "trigger_evidence": [
        {
          "artifact_path": "runtime/probes/probe_003_attempt_0.json",
          "pointer": "trigger_status",
          "planned": true
        }
      ],
      "adb_trigger_is_not_external_reachability": true,
      "canary_status": "NOT_REQUIRED",
      "execution_blocked": false,
      "coverage_complete": false,
      "url_evidence_states": [
        "ATTACK_PATH_UNCONFIRMED"
      ]
    },
    "canary": "NOT_REQUIRED",
    "conflicts": []
  }
]
```
