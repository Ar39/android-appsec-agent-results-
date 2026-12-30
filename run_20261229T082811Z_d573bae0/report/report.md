# Executor Fixture 真实设备测试

本 run 不调用 LLM，不生成漏洞结论。它只验证新模板执行与客观证据。

```json
[
  {
    "probe_id": "probe_001",
    "facts": {
      "run_match": true,
      "trigger_success": false,
      "required_hooks_installed": false,
      "target_process_match": false,
      "target_path_reached": false,
      "valid_invocation_count": 0,
      "manifest_reachability": "PUBLIC",
      "externally_reachable": true,
      "test_triggerable": true,
      "triggered": false,
      "reachability_evidence": [
        "targetSdkVersion=29 legacy exported default plus an Activity Intent filter",
        "No component/application permission restriction was reported by ASC"
      ],
      "trigger_evidence": [
        {
          "artifact_path": "runtime/probes/probe_001_blocked.json",
          "pointer": "trigger_status",
          "planned": true
        }
      ],
      "adb_trigger_is_not_external_reachability": true,
      "canary_status": "NOT_OBSERVED",
      "execution_blocked": true,
      "coverage_complete": false,
      "url_evidence_states": [
        "UNTRUSTED_URL_SOURCE_IDENTIFIED",
        "ATTACK_PATH_UNCONFIRMED"
      ]
    },
    "canary": "NOT_OBSERVED",
    "conflicts": [
      "Frida PID is not backed by a target package process identity snapshot"
    ]
  },
  {
    "probe_id": "probe_002",
    "facts": {
      "run_match": true,
      "trigger_success": false,
      "required_hooks_installed": false,
      "target_process_match": false,
      "target_path_reached": false,
      "valid_invocation_count": 0,
      "manifest_reachability": "PUBLIC",
      "externally_reachable": true,
      "test_triggerable": true,
      "triggered": false,
      "reachability_evidence": [
        "targetSdkVersion=29 legacy exported default plus an Activity Intent filter",
        "No component/application permission restriction was reported by ASC"
      ],
      "trigger_evidence": [
        {
          "artifact_path": "runtime/probes/probe_002_blocked.json",
          "pointer": "trigger_status",
          "planned": true
        }
      ],
      "adb_trigger_is_not_external_reachability": true,
      "canary_status": "NOT_OBSERVED",
      "execution_blocked": true,
      "coverage_complete": false,
      "url_evidence_states": [
        "UNTRUSTED_URL_SOURCE_IDENTIFIED",
        "ATTACK_PATH_UNCONFIRMED"
      ]
    },
    "canary": "NOT_OBSERVED",
    "conflicts": [
      "Frida PID is not backed by a target package process identity snapshot"
    ]
  },
  {
    "probe_id": "probe_003",
    "facts": {
      "run_match": true,
      "trigger_success": false,
      "required_hooks_installed": false,
      "target_process_match": false,
      "target_path_reached": false,
      "valid_invocation_count": 0,
      "manifest_reachability": "PUBLIC",
      "externally_reachable": true,
      "test_triggerable": true,
      "triggered": false,
      "reachability_evidence": [
        "targetSdkVersion=29 legacy exported default plus an Activity Intent filter",
        "No component/application permission restriction was reported by ASC"
      ],
      "trigger_evidence": [
        {
          "artifact_path": "runtime/probes/probe_003_blocked.json",
          "pointer": "trigger_status",
          "planned": true
        }
      ],
      "adb_trigger_is_not_external_reachability": true,
      "canary_status": "NOT_REQUIRED",
      "execution_blocked": true,
      "coverage_complete": false,
      "url_evidence_states": [
        "UNTRUSTED_URL_SOURCE_IDENTIFIED",
        "ATTACK_PATH_UNCONFIRMED"
      ]
    },
    "canary": "NOT_REQUIRED",
    "conflicts": [
      "Frida PID is not backed by a target package process identity snapshot"
    ]
  }
]
```
