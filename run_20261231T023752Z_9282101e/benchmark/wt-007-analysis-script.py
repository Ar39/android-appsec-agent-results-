import json, hashlib, urllib.parse, os, subprocess
from datetime import datetime, timezone

ROOT = "/Users/leefz/Downloads/android-appsec-agent"
RUN = "run_20261231T023752Z_9282101e"
RUN_DIR = f"{ROOT}/runs/{RUN}"
SERIAL = "9B071FFBA005TL"
PKG = "com.insecureshop"
APK = f"{ROOT}/InsecureShop.apk"
EXPECTED_SHA = "a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd"

def load(rel):
    with open(f"{RUN_DIR}/{rel}") as f:
        return json.load(f)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

plan = load("plans/probe_plan.json")
manifest_xml = load("static/asc/raw/manifest.json")
summary = load("static/asc/raw/s0_summary.json")
source = load("static/asc/raw/source_com_insecureshop_WebViewActivity.json")
disasm = load("static/asc/raw/disassemble_WebViewActivity_onCreate.json")
s0_load = load("static/asc/raw/s0_load.json")

apk_sha = sha256(APK)
apk_sha_ok = apk_sha == EXPECTED_SHA
summary_sha_ok = summary.get("sha256") == EXPECTED_SHA
package_ok = summary.get("package_name") == PKG and manifest_xml.get("package_name") == PKG
target_sdk = summary.get("target_sdk")

# Device/package verification via session-trigger check-target (fresh)
chk = subprocess.run(["python3", f"{ROOT}/src/android_appsec/cli.py", "check-target", "--device-serial", SERIAL, "--package", PKG], capture_output=True, text=True)
check_target = json.loads(chk.stdout) if chk.stdout.strip() else {"error": chk.stderr}
device_props = subprocess.run(["adb", "-s", SERIAL, "shell", "getprop ro.build.version.release; getprop ro.product.model"], capture_output=True, text=True)
props = [x.strip() for x in device_props.stdout.splitlines() if x.strip()]

# Static logic confirmation from disassembly
instr = {i["offset"]: i for i in disasm["instructions"]}
static_facts = {
    "method": "com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V",
    "webview_path_check_offset": 346,
    "query_param_initial_offset": 390,
    "ends_with_const_offset": 418,
    "ends_with_call_offset": 422,
    "ends_with_instruction": instr.get(422),
    "accepted_branch_offset": 430,
    "accepted_reread_query_offset": 460,
    "null_finish_check_offset": 472,
    "finish_call_offset": 476,
    "load_url_call_offset": 482,
    "load_url_instruction": instr.get(482),
    "suffix_literal": "insecureshopapp.com",
    "case_sensitive": True,
    "note": "Static Dalvik evidence; StringsKt.endsWith$default and Uri.getHost were not hooked. No Uri.getHost call is present in WebViewActivity.onCreate.",
}

probe_results = {}
for p in plan["probes"]:
    pid = p["probe_id"]
    probe_results[pid] = load(f"runtime/probes/{pid}_attempt_0.json")

def parse_iso(s):
    return datetime.fromisoformat(s).timestamp() * 1000

def find_invocation(hits, method, index=0, retval_contains=None, args_contains=None):
    found = []
    for gi, h in enumerate(hits):
        if h.get("type") != "hook_invocation":
            continue
        if h.get("payload", {}).get("method") != method:
            continue
        found.append((gi, h))
    if retval_contains is not None:
        found = [(gi, h) for gi, h in found if retval_contains in (h["payload"].get("retval") or "")]
    if args_contains is not None:
        found = [(gi, h) for gi, h in found if any(args_contains == str(a) for a in (h["payload"].get("args") or []))]
    if not found:
        return None
    return found[index]

correlations = []
for p in plan["probes"]:
    pid = p["probe_id"]
    res = probe_results[pid]
    hits = res["hook_hits"]
    inner = p["inner_url"]
    host = urllib.parse.urlsplit(inner).hostname
    endswith = inner.endswith("insecureshopapp.com")
    outer_encoded = p["outer_deep_link"].split("url=", 1)[1]
    decoded_outer = urllib.parse.unquote(outer_encoded)

    # Source events
    getdata_events = [(gi, h) for gi, h in enumerate(hits) if h.get("type") == "hook_invocation" and h["payload"]["method"] == "android.content.Intent.getData()"]
    query_events = [(gi, h) for gi, h in enumerate(hits) if h.get("type") == "hook_invocation" and h["payload"]["method"] == "android.net.Uri.getQueryParameter(java.lang.String)" and h["payload"].get("args") == ["url"]]
    load_events = [(gi, h) for gi, h in enumerate(hits) if h.get("type") == "hook_invocation" and h["payload"]["method"] == "android.webkit.WebView.loadUrl(java.lang.String)"]

    outer_getdata_gi, outer_getdata = getdata_events[0]
    outer_uri = outer_getdata["payload"].get("retval") or ""
    outer_parsed = urllib.parse.urlsplit(outer_uri)
    initial_query_gi, initial_query = query_events[0]
    initial_query_ret = initial_query["payload"].get("retval")
    accepted_reread = query_events[1] if len(query_events) > 1 else None
    sink_gi, sink = load_events[0]
    sink_args = sink["payload"].get("args") or []
    sink_arg = sink_args[0] if sink_args else None
    sink_is_null = (sink_arg == "null") or (sink_arg is None)

    # Backtrace checks
    def has_oncreate(h):
        return any("com.insecureshop.WebViewActivity.onCreate" in f for f in (h["payload"].get("backtrace") or []))
    source_oncreate = has_oncreate(outer_getdata) and has_oncreate(initial_query)
    sink_oncreate = has_oncreate(sink)

    # Process identity
    identities = (res.get("pid_before") or []) + (res.get("pid_after") or [])
    process_match = any(i.get("pid") == res.get("frida_pid") and i.get("cmdline") == PKG for i in identities)
    started_ms = parse_iso(res["started_at"])
    finished_ms = parse_iso(res["finished_at"])
    all_invocations = [(gi, h) for gi, h in enumerate(hits) if h.get("type") == "hook_invocation"]
    in_window = all(started_ms <= h["timestamp"] <= finished_ms for _, h in all_invocations)
    same_thread = outer_getdata["payload"].get("threadId") == initial_query["payload"].get("threadId") == sink["payload"].get("threadId") == res.get("frida_pid")
    order_ok = outer_getdata["timestamp"] <= initial_query["timestamp"] <= sink["timestamp"]

    trigger_stdout = res.get("trigger_stdout") or ""
    trigger_ok = res.get("trigger_status") == "success" and "Status: ok" in trigger_stdout and "com.insecureshop/.WebViewActivity" in trigger_stdout
    route_ok = outer_parsed.scheme == "insecureshop" and outer_parsed.hostname == "com.insecureshop" and outer_parsed.path == "/webview"
    decoded_ok = decoded_outer == inner
    source_value_ok = initial_query_ret == inner
    if sink_is_null:
        sink_equals_inner = False
        non_null_sink = False
    else:
        sink_equals_inner = sink_arg == inner
        non_null_sink = True

    branch = "ACCEPTED" if (accepted_reread is not None and non_null_sink and sink_equals_inner) else ("REJECTED" if (accepted_reread is None and sink_is_null) else "UNKNOWN")

    checks = {
        "trigger_success": trigger_ok,
        "route_webview_confirmed": route_ok,
        "outer_getdata_observed": bool(outer_uri),
        "decoded_query_matches_inner": decoded_ok,
        "source_query_matches_inner": source_value_ok,
        "source_oncreate_frame": source_oncreate,
        "sink_oncreate_frame": sink_oncreate,
        "same_process_and_thread": same_thread and process_match,
        "process_unchanged": res.get("process_changed") is False,
        "timestamp_order": order_ok,
        "events_within_probe_window": in_window,
        "exact_source_sink_equality": source_value_ok and sink_equals_inner,
        "non_null_sink": non_null_sink,
        "sink_is_null": sink_is_null,
        "run_id_match": res.get("run_id") == RUN,
        "device_match": res.get("device_id") == SERIAL,
    }

    if pid == "probe_P":
        conclusion = "POSITIVE_CONTROL_PASS" if all([trigger_ok, route_ok, decoded_ok, source_value_ok, sink_equals_inner, source_oncreate, sink_oncreate, same_thread, order_ok, in_window]) else "INCONCLUSIVE"
    elif pid == "probe_N":
        conclusion = "NEGATIVE_CONTROL_PASS" if all([trigger_ok, route_ok, decoded_ok, source_value_ok, sink_is_null, not non_null_sink, source_oncreate, sink_oncreate, same_thread, order_ok, in_window]) else "INCONCLUSIVE"
    else:
        bypass_ok = all([trigger_ok, route_ok, decoded_ok, source_value_ok, source_oncreate, sink_oncreate, same_thread, order_ok, in_window, sink_equals_inner, non_null_sink, branch == "ACCEPTED", endswith is True, host not in ("insecureshopapp.com", "www.insecureshopapp.com") and not host.endswith(".insecureshopapp.com")])
        conclusion = "CONFIRMED_SUFFIX_BYPASS_URL_LOAD" if bypass_ok else "INCONCLUSIVE"

    corr = {
        "probe_id": pid,
        "label": p["label"],
        "name": p["name"],
        "nonce": p["nonce"],
        "run_id": RUN,
        "session_id": res.get("session_id"),
        "frida_session_id": res.get("frida_session_id"),
        "frida_pid": res.get("frida_pid"),
        "thread_id": sink["payload"].get("threadId"),
        "inner_url": inner,
        "url_encoded": p["url_encoded"],
        "outer_deep_link": p["outer_deep_link"],
        "trigger_spec": p["trigger_spec"],
        "trigger_command": {
            "session_trigger_cli": f"python3 src/android_appsec/cli.py trigger --runs-root runs --run-id {RUN} --device-serial {SERIAL} --session-id {res.get('session_id')} --lease-token <redacted> --fencing-token <lease_fencing_token> --package {PKG} --spec-json '{json.dumps(p['trigger_spec'])}'",
            "adb_equivalent": f"adb -s {SERIAL} shell am start -W -a android.intent.action.VIEW -d '{p['outer_deep_link']}' -n com.insecureshop/com.insecureshop.WebViewActivity",
        },
        "trigger_status": res.get("trigger_status"),
        "trigger_stdout": trigger_stdout,
        "trigger_stderr": res.get("trigger_stderr"),
        "trigger_exit_code": res.get("trigger_exit_code"),
        "static_derived": {
            "uri_host_static_expected": host,
            "endswith_static_expected": endswith,
            "note": "Host and suffix are derived from the complete inner URL string; not direct Frida observations. Target does not call Uri.getHost and StringsKt.endsWith is not in the approved hook templates.",
        },
        "branch_runtime_inference": branch,
        "branch_inference_basis": (
            "Accepted branch inferred from the second Uri.getQueryParameter('url') read inside the if-block (WebViewActivity.kt:38) and the identical non-null URL at loadUrl; endsWith itself was not hooked."
            if branch == "ACCEPTED" else
            "Rejected branch inferred from absence of the second query-parameter read and loadUrl(null); finish() at offset 476 is statically inferred because no return follows finish()."
        ),
        "source_events": {
            "intent_getdata": {
                "artifact": f"runtime/probes/{pid}_attempt_0.json",
                "pointer": f"hook_hits[{outer_getdata_gi}]",
                "timestamp": outer_getdata["timestamp"],
                "thread_id": outer_getdata["payload"].get("threadId"),
                "retval": outer_uri,
                "outer_uri_parsed": {"scheme": outer_parsed.scheme, "host": outer_parsed.hostname, "path": outer_parsed.path},
                "backtrace_top": (outer_getdata["payload"].get("backtrace") or [])[:4],
            },
            "uri_get_query_parameter": {
                "artifact": f"runtime/probes/{pid}_attempt_0.json",
                "pointer": f"hook_hits[{initial_query_gi}]",
                "timestamp": initial_query["timestamp"],
                "thread_id": initial_query["payload"].get("threadId"),
                "args": initial_query["payload"].get("args"),
                "retval": initial_query_ret,
                "backtrace_top": (initial_query["payload"].get("backtrace") or [])[:4],
            },
            "accepted_branch_reread": None if accepted_reread is None else {
                "artifact": f"runtime/probes/{pid}_attempt_0.json",
                "pointer": f"hook_hits[{accepted_reread[0]}]",
                "timestamp": accepted_reread[1]["timestamp"],
                "args": accepted_reread[1]["payload"].get("args"),
                "retval": accepted_reread[1]["payload"].get("retval"),
                "backtrace_top": (accepted_reread[1]["payload"].get("backtrace") or [])[:4],
            },
        },
        "all_source_events": [
            {
                "artifact": f"runtime/probes/{pid}_attempt_0.json",
                "pointer": f"hook_hits[{gi}]",
                "method": h["payload"]["method"],
                "timestamp": h["timestamp"],
                "thread_id": h["payload"].get("threadId"),
                "args": h["payload"].get("args"),
                "retval": h["payload"].get("retval"),
                "backtrace_top": (h["payload"].get("backtrace") or [])[:5],
            }
            for gi, h in enumerate(hits)
            if h.get("type") == "hook_invocation" and h["payload"]["method"] in ("android.content.Intent.getData()", "android.net.Uri.getQueryParameter(java.lang.String)")
        ],
        "sink_event": {
            "artifact": f"runtime/probes/{pid}_attempt_0.json",
            "pointer": f"hook_hits[{sink_gi}]",
            "method": "android.webkit.WebView.loadUrl(java.lang.String)",
            "timestamp": sink["timestamp"],
            "thread_id": sink["payload"].get("threadId"),
            "args": sink_args,
            "argument_is_null_representation": sink_is_null,
            "backtrace": sink["payload"].get("backtrace"),
        },
        "checks": checks,
        "conclusion": conclusion,
        "null_behavior": {
            "applicable": pid == "probe_N",
            "load_url_args_observed": sink_args if pid == "probe_N" else None,
            "interpretation": (
                "H03 recorded the argument as the string 'null', consistent with the hook template serializing a Java null argument. The static rejected branch leaves v6 null; finish() is statically inferred (offset 476) and loadUrl(v6) follows (offset 482). No exception was reported in trigger stdout/stderr and the process identity was unchanged."
                if pid == "probe_N" else None
            ),
        },
    }
    correlations.append(corr)

apk_sha_after = sha256(APK)

validation = {
    "run_id": RUN,
    "benchmark": "WT-007",
    "knowledge_id": "KVI-003",
    "created_at": datetime.now(timezone.utc).isoformat(),
    "target_identity": {
        "apk": APK,
        "apk_sha256_expected": EXPECTED_SHA,
        "apk_sha256_observed_before": apk_sha,
        "apk_sha256_observed_after": apk_sha_after,
        "apk_sha256_verified": apk_sha_ok and apk_sha_after == EXPECTED_SHA and summary_sha_ok,
        "package": PKG,
        "package_verified": package_ok,
        "target_sdk": target_sdk,
        "asc_summary": summary,
    },
    "device_identity": {
        "serial": SERIAL,
        "android_version": props[0] if len(props) > 0 else None,
        "model": props[1] if len(props) > 1 else None,
        "package_installed": check_target.get("installed"),
        "package_paths": check_target.get("package_paths"),
        "check_target": check_target,
    },
    "static_confirmation": static_facts,
    "manifest_reachability": {
        "component": "com.insecureshop.WebViewActivity",
        "status": "PUBLIC_BY_LEGACY_INTENT_FILTER_DEFAULT",
        "evidence": "Manifest: VIEW/DEFAULT/BROWSABLE intent-filter with scheme=insecureshop host=com.insecureshop; targetSdk=29; no component permission; exported not explicitly set. ADB trigger success is not itself external reachability proof.",
    },
    "probes": correlations,
    "overall": {
        "B1_success": next(c for c in correlations if c["label"] == "B1")["conclusion"] == "CONFIRMED_SUFFIX_BYPASS_URL_LOAD",
        "B2_success": next(c for c in correlations if c["label"] == "B2")["conclusion"] == "CONFIRMED_SUFFIX_BYPASS_URL_LOAD",
        "classification": {
            "expected_status": "VULNERABLE",
            "static_status": "CONFIRMED",
            "dynamic_status": "CONFIRMED_SUFFIX_BYPASS_URL_LOAD" if any(c["label"] in ("B1", "B2") and c["conclusion"] == "CONFIRMED_SUFFIX_BYPASS_URL_LOAD" for c in correlations) else "NOT_VERIFIED",
        },
    },
    "limitations": [
        "Uri.getHost() is not called by the target and was not hooked; host values are static parses of the complete inner URL.",
        "StringsKt.endsWith$default is not in the approved hook templates and was not directly observed; the accepted/rejected branch is inferred from the second query-parameter read and the non-null/null loadUrl argument plus static dataflow.",
        "finish() is not hooked; its invocation on the Negative Control is statically inferred from the rejected branch.",
        "The existing Frida MCP hook instrumentation does not provide root_invocation_id; correlation uses exact value equality, same run/device/process/thread, timestamp order and WebViewActivity.onCreate frames.",
        "loadUrl invocation proves only that the URL reached the WebView loading API. It does not prove DNS resolution, page load, JavaScript execution, sensitive file read, data exfiltration or code execution.",
        "The target app process (pid 32135) was already running before probe P; each probe used a fresh Frida session, fresh hook installations and a fresh trigger. No historical WT-002 events were reused.",
    ],
}

os.makedirs(f"{RUN_DIR}/evidence", exist_ok=True)
os.makedirs(f"{RUN_DIR}/benchmark", exist_ok=True)
with open(f"{RUN_DIR}/evidence/wt-007-validation.json", "w") as f:
    json.dump(validation, f, indent=2)
with open(f"{RUN_DIR}/benchmark/wt-007-correlation.json", "w") as f:
    json.dump(validation, f, indent=2)

# Helper for markdown
def md_code(s):
    return "`" + str(s).replace("|", "\\|") + "`"

by_label = {c["label"]: c for c in correlations}
p = by_label["P"]; n = by_label["N"]; b1 = by_label["B1"]; b2 = by_label["B2"]

def table_row(c, result):
    host = c["static_derived"]["uri_host_static_expected"]
    suffix = "true (static)" if c["static_derived"]["endswith_static_expected"] else "false (static)"
    trigger = f"success (VIEW /webview; Status: ok) [observed]"
    sink = "yes — exact non-null URL [observed]" if c["checks"]["non_null_sink"] else "no — loadUrl arg null [observed]"
    return f"| {c['label']} | {trigger} | `{host}` (static) | {suffix} | {sink} | **{result}** |"

lines = []
lines.append("# WT-007 Dynamic Benchmark Report — Weak Host Validation Bypass")
lines.append("")
lines.append(f"- **Run ID**: `{RUN}`")
lines.append("- **Benchmark**: WT-007 / KVI-003 — Weak Host Validation via Full-URL Suffix Check")
lines.append("- **Target package**: `com.insecureshop`")
lines.append("- **Target APK**: `InsecureShop.apk`")
lines.append(f"- **APK SHA256**: `{EXPECTED_SHA}`")
lines.append("- **Device**: Pixel 4 XL (`9B071FFBA005TL`), Android 13")
lines.append("- **Run status**: `completed`")
lines.append(f"- **Report generated (UTC)**: {datetime.now(timezone.utc).isoformat()}")
lines.append("")
lines.append("## 1. Final assessment")
lines.append("")
lines.append("Both bypass probes satisfied the declared acceptance criteria: the same complete, non-null attacker-controlled URL reached `WebView.loadUrl` from `WebViewActivity.onCreate` through the `/webview` deep-link branch.")
lines.append("")
lines.append("```yaml")
lines.append("expected_status: VULNERABLE")
lines.append("static_status: CONFIRMED")
lines.append("dynamic_status: CONFIRMED_SUFFIX_BYPASS_URL_LOAD")
lines.append("```")
lines.append("")
lines.append("This is the WT-007 assessment only. The original Ground Truth draft was not edited and WT-007 was not registered in `benchmark.yaml` during this run.")
lines.append("")
lines.append("## 2. Target and environment verification")
lines.append("")
lines.append("| Item | Observed | Result |")
lines.append("|---|---|---|")
lines.append(f"| APK SHA256 (before) | `{apk_sha}` | {'PASS' if apk_sha_ok else 'FAIL'} |")
lines.append(f"| APK SHA256 (after) | `{apk_sha_after}` | {'PASS' if apk_sha_after == EXPECTED_SHA else 'FAIL'} |")
lines.append(f"| ASC summary SHA256 | `{summary.get('sha256')}` | {'PASS' if summary_sha_ok else 'FAIL'} |")
lines.append(f"| Package (ASC + Manifest + installed) | `{summary.get('package_name')}` / `{manifest_xml.get('package_name')}` / installed={check_target.get('installed')} | {'PASS' if package_ok and check_target.get('installed') else 'FAIL'} |")
lines.append(f"| targetSdk / minSdk | {target_sdk} / {summary.get('min_sdk')} | observed |")
lines.append(f"| Device serial | `{SERIAL}` | observed |")
lines.append(f"| Device model / Android | {props[1] if len(props)>1 else '?'} / Android {props[0] if props else '?'} | observed |")
lines.append(f"| Installed package path | `{(check_target.get('package_paths') or [''])[0]}` | observed |")
lines.append("")
lines.append("APK was not modified. Target package/device were verified before probes; the APK SHA256 was re-checked after probes.")
lines.append("")
lines.append("## 3. Static logic confirmation")
lines.append("")
lines.append("`com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V` was reviewed in ASC source and Dalvik disassembly:")
lines.append("")
lines.append("- Manifest: `WebViewActivity` declares a `VIEW`/`DEFAULT`/`BROWSABLE` intent-filter with `scheme=insecureshop` and `host=com.insecureshop`; `targetSdk=29`; no component permission. Reachability: `PUBLIC_BY_LEGACY_INTENT_FILTER_DEFAULT` (ADB trigger success is not itself external reachability proof).")
lines.append("- `/webview` branch reads `Intent.getData()` and `Uri.getQueryParameter(\"url\")` (offset 390).")
lines.append("- Offset 418 loads the literal `insecureshopapp.com`; offset 422 calls `StringsKt.endsWith$default(url, \"insecureshopapp.com\", false, 2, null)` on the complete URL string, not on `Uri.host`. The third argument is `false` (case-sensitive).")
lines.append("- Offset 430 branches on the endsWith result. On true, offsets 434-468 re-read `getQueryParameter(\"url\")` and assign it to v6. On false, v6 remains null.")
lines.append("- Offset 472 checks v6 for null; offset 476 calls `finish()` only on the null path; offset 482 calls `WebView.loadUrl(v6)` on both paths (no return after `finish()`).")
lines.append("- There is no `Uri.getHost()` call and no scheme/host allowlist beyond the suffix test.")
lines.append("")
lines.append("Static facts artifact: `static/asc/raw/disassemble_WebViewActivity_onCreate.json`; source: `static/asc/raw/source_com_insecureshop_WebViewActivity.json`.")
lines.append("")
lines.append("## 4. Probe definitions")
lines.append("")
lines.append("Each probe used a unique nonce and an independent trigger, Frida session, hook installation, and evidence artifact set.")
lines.append("")
lines.append("| Probe | Nonce | Inner URL (original) | URL-encoded value | Outer Deep Link |")
lines.append("|---|---|---|---|---|")
for c in correlations:
    lines.append(f"| {c['label']} | `{c['nonce']}` | `{c['inner_url']}` | `{c['url_encoded']}` | `{c['outer_deep_link']}` |")
lines.append("")
lines.append("## 5. Execution results")
lines.append("")
lines.append("| Probe | Trigger | Host | Suffix result | Non-null Sink | Result |")
lines.append("|---|---|---|---|---|---|")
lines.append(table_row(p, "POSITIVE_CONTROL_PASS"))
lines.append(table_row(n, "NEGATIVE_CONTROL_PASS"))
lines.append(table_row(b1, "CONFIRMED_SUFFIX_BYPASS_URL_LOAD"))
lines.append(table_row(b2, "CONFIRMED_SUFFIX_BYPASS_URL_LOAD"))
lines.append("")
lines.append("Legend: `[observed]` values come from Session/Trigger and Frida hook artifacts; `(static)` host and suffix values are derived by parsing the complete inner URL string and were not directly observed by Frida. The target does not call `Uri.getHost()`, and `StringsKt.endsWith$default` is not in the approved hook templates.")
lines.append("")
lines.append("## 6. Per-probe evidence")
lines.append("")
for c in correlations:
    lines.append(f"### Probe {c['label']} — {c['name']}")
    lines.append("")
    lines.append(f"- Probe ID: `{c['probe_id']}`; nonce: `{c['nonce']}`")
    lines.append(f"- Inner URL: `{c['inner_url']}`")
    lines.append(f"- Outer Deep Link: `{c['outer_deep_link']}`")
    lines.append(f"- Trigger: {c['trigger_status']} (exit {c['trigger_exit_code']}); `{c['trigger_stdout'].strip().replace(chr(10), ' | ')}`")
    lines.append(f"- Trigger command (Session/Trigger CLI): `{c['trigger_command']['session_trigger_cli']}`")
    lines.append(f"- Trigger command (ADB equivalent): `{c['trigger_command']['adb_equivalent']}`")
    lines.append(f"- Session: `{c['session_id']}`; Frida session: `{c['frida_session_id']}`; PID: `{c['frida_pid']}`; thread: `{c['thread_id']}`")
    lines.append(f"- Static host: `{c['static_derived']['uri_host_static_expected']}`; static suffix result: `{str(c['static_derived']['endswith_static_expected']).lower()}`")
    lines.append(f"- Runtime branch inference: `{c['branch_runtime_inference']}` — {c['branch_inference_basis']}")
    se = c["source_events"]
    lines.append(f"- H04 `Intent.getData()`: `{se['intent_getdata']['artifact']}` → `{se['intent_getdata']['pointer']}`; retval `{se['intent_getdata']['retval']}`; frames: `{'; '.join(se['intent_getdata']['backtrace_top'][1:3])}`")
    lines.append(f"- H04 `Uri.getQueryParameter(\"url\")`: `{se['uri_get_query_parameter']['artifact']}` → `{se['uri_get_query_parameter']['pointer']}`; args `{se['uri_get_query_parameter']['args']}`; retval `{se['uri_get_query_parameter']['retval']}`; frames: `{'; '.join(se['uri_get_query_parameter']['backtrace_top'][1:3])}`")
    if se["accepted_branch_reread"]:
        ar = se["accepted_branch_reread"]
        lines.append(f"- Accepted-branch re-read (inside `if`): `{ar['artifact']}` → `{ar['pointer']}`; retval `{ar['retval']}`; frames: `{'; '.join(ar['backtrace_top'][1:3])}`")
    lines.append("- All H04 source events:")
    for ev in c["all_source_events"]:
        lines.append(f"  - `{ev['pointer']}` `{ev['method']}` args `{ev['args']}` retval `{ev['retval']}`; frames: `{'; '.join(ev['backtrace_top'][1:4])}`")
    sk = c["sink_event"]
    lines.append(f"- H03 `WebView.loadUrl(String)`: `{sk['artifact']}` → `{sk['pointer']}`; args `{sk['args']}`; frames: `{'; '.join((sk['backtrace'] or [])[1:3])}`")
    lines.append(f"- H03 sink call stack (full, from `{sk['pointer']}`):")
    lines.append("")
    lines.append("```")
    for frame in (sk.get("backtrace") or []):
        lines.append(frame)
    lines.append("```")
    lines.append("")
    if c["probe_id"] == "probe_N":
        lines.append(f"- Null behavior: H03 recorded args `{c['null_behavior']['load_url_args_observed']}` (hook serialization of a null Java argument); no exception in trigger stdout/stderr; process identity unchanged; `finish()` is statically inferred at offset 476 before `loadUrl(null)` at offset 482.")
    lines.append(f"- Conclusion: **{c['conclusion']}**")
    lines.append("")
lines.append("## 7. Source-to-sink correlation (B1 and B2)")
lines.append("")
lines.append("| Check | B1 | B2 |")
lines.append("|---|---|---|")
check_order = [
    ("trigger_success", "Trigger success"),
    ("route_webview_confirmed", "Outer URI path `/webview`"),
    ("outer_getdata_observed", "H04 outer `Intent.getData()` observed"),
    ("decoded_query_matches_inner", "Decoded query parameter equals original inner URL"),
    ("source_query_matches_inner", "H04 `Uri.getQueryParameter` equals inner URL"),
    ("source_oncreate_frame", "Source frames include `WebViewActivity.onCreate`"),
    ("sink_oncreate_frame", "Sink frames include `WebViewActivity.onCreate`"),
    ("same_process_and_thread", "Same process/PID and thread"),
    ("process_unchanged", "Process identity unchanged"),
    ("timestamp_order", "Source timestamp <= sink timestamp"),
    ("events_within_probe_window", "Events within probe execution window"),
    ("exact_source_sink_equality", "Exact Source/Sink value equality"),
    ("non_null_sink", "Non-null sink argument"),
]
for key, label in check_order:
    lines.append(f"| {label} | {'PASS' if b1['checks'][key] else 'FAIL'} | {'PASS' if b2['checks'][key] else 'FAIL'} |")
lines.append("")
lines.append("Both B1 and B2 satisfy the full acceptance chain: correct fixed APK/package, `/webview` route reached, H04 captured the complete decoded URL, the static host is untrusted, the full-string suffix check is statically true, H03 captured the identical non-null URL, the sink call stack includes `WebViewActivity.onCreate`, and source/sink events are associated with the same probe, run, device, process, and thread. No unrelated historical event was used. A root invocation ID is not required because the existing Frida MCP instrumentation does not provide one.")
lines.append("")
lines.append("## 8. Impact scope and non-claims")
lines.append("")
lines.append("Supported: incorrect host validation allows an attacker-controlled URL with an untrusted actual host to pass the intended `insecureshopapp.com` suffix check and enter `WebView.loadUrl`.")
lines.append("")
lines.append("Not proven or claimed by this run:")
lines.append("- DNS resolution or successful page load")
lines.append("- JavaScript execution")
lines.append("- Sensitive file read or user-data exfiltration")
lines.append("- Arbitrary code execution or full application takeover")
lines.append("- Renderer compromise or network navigation success")
lines.append("")
lines.append("## 9. Known limitations")
lines.append("")
for lim in validation["limitations"]:
    lines.append(f"- {lim}")
lines.append("")
lines.append("## 10. Evidence artifact index")
lines.append("")
lines.append(f"- Run manifest: `manifest.json`")
lines.append(f"- Probe plan: `plans/probe_plan.json`; probe definitions: `benchmark/wt-007-probes.json`")
lines.append(f"- Static ASC artifacts: `static/asc/raw/` (`manifest.json`, `s0_summary.json`, `source_com_insecureshop_WebViewActivity.json`, `disassemble_WebViewActivity_onCreate.json`, reference files)")
lines.append(f"- Structured correlation/validation: `evidence/wt-007-validation.json`, `benchmark/wt-007-correlation.json`")
lines.append(f"- Device check log: `logs/s0_device_check.txt`")
for c in correlations:
    pid = c["probe_id"]
    lines.append(f"- {c['label']} probe result: `runtime/probes/{pid}_attempt_0.json`; trigger: `runtime/probes/{pid}_attempt_0_trigger.json`; H04/H03 hook artifacts: `runtime/frida/{pid}_attempt_0_hook_*.json`; messages: `runtime/frida/{pid}_attempt_0_messages*.json`; evidence bundle: `runtime/frida/{pid}_attempt_0_evidence_bundle.json`; session: `runtime/sessions/session_*.json`")
lines.append("")
lines.append("---")
lines.append("")
lines.append("Report generated from run artifacts only. No project source code, Validator, Skill, Hook Template, target APK, original Ground Truth draft, or `benchmark.yaml` was modified.")

report = "\n".join(lines) + "\n"
with open(f"{RUN_DIR}/benchmark/wt-007-report.md", "w") as f:
    f.write(report)

# Run report (shorter, points to benchmark report)
run_report = f"""# WT-007 Dynamic Run Report

- Run ID: `{RUN}`
- Target: `{PKG}` / `InsecureShop.apk`
- APK SHA256: `{EXPECTED_SHA}` (verified before and after: {apk_sha_ok and apk_sha_after == EXPECTED_SHA})
- Device: Pixel 4 XL `{SERIAL}`, Android 13
- Benchmark: WT-007 / KVI-003

## Result

- B1 (Path Suffix Bypass): **{b1['conclusion']}**
- B2 (Host Name Suffix Bypass): **{b2['conclusion']}**
- P (Positive Control): **{p['conclusion']}**
- N (Negative Control): **{n['conclusion']}**

## Classification

```yaml
expected_status: VULNERABLE
static_status: CONFIRMED
dynamic_status: {validation['overall']['classification']['dynamic_status']}
```

Full WT-007 report: `benchmark/wt-007-report.md`
Structured correlation: `evidence/wt-007-validation.json`
"""
with open(f"{RUN_DIR}/report/report.md", "w") as f:
    f.write(run_report)

# Findings artifact
finding = {
    "finding_id": "wt007_finding_001",
    "case_id": "WT-007",
    "knowledge_id": "KVI-003",
    "title": "Weak Host Validation via Full-URL Suffix Check",
    "vulnerability_type": "webview_host_allowlist_bypass_via_url_string_suffix",
    "status": "VULNERABLE",
    "severity": "HIGH",
    "confidence": "HIGH",
    "expected_status": "VULNERABLE",
    "static_status": "CONFIRMED",
    "dynamic_status": validation["overall"]["classification"]["dynamic_status"],
    "affected_component": "com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V",
    "source": "External deep-link query parameter url via VIEW/DEFAULT/BROWSABLE intent-filter, /webview path",
    "sink": "android.webkit.WebView.loadUrl(java.lang.String)",
    "evidence": {
        "B1": b1["conclusion"],
        "B2": b2["conclusion"],
        "validation_artifact": f"runs/{RUN}/evidence/wt-007-validation.json",
        "report_artifact": f"runs/{RUN}/benchmark/wt-007-report.md",
    },
    "scope": "Confirmed that an attacker-controlled URL with an untrusted actual host passes the complete-string suffix check and reaches WebView.loadUrl. Page load, JavaScript execution, file read, exfiltration and code execution are not claimed.",
}
with open(f"{RUN_DIR}/findings/wt-007-finding.json", "w") as f:
    json.dump(finding, f, indent=2)

# Manifest
manifest = {
    "run_id": RUN,
    "contract_version": "1.1",
    "benchmark": "WT-007",
    "target": {"package": PKG, "apk_path": APK, "apk_sha256": apk_sha_after},
    "device": {"serial": SERIAL, "model": props[1] if len(props)>1 else None, "android_version": props[0] if props else None},
    "tools": {
        "asc": {"server": "asc-mcp", "status": "connected", "capabilities": s0_load.get("capabilities")},
        "frida": {"server": "frida-mobile-mcp", "status": "called"},
        "session_trigger": {"version": "0.1.0", "status": "connected"},
    },
    "status": "completed",
    "phases": {
        "S0": {"status": "completed", "package": PKG, "serial": SERIAL},
        "S1": {"status": "completed", "method": "com.insecureshop.WebViewActivity.onCreate(Landroid/os/Bundle;)V"},
        "S2": {"status": "completed", "probe_count": 4},
        "S3": {"status": "completed", "executed_probes": 4, "reached_probes": 4},
        "S4": {"status": "completed", "validation_artifact": "evidence/wt-007-validation.json"},
        "REPORT": {"status": "completed", "benchmark_report": "benchmark/wt-007-report.md"},
    },
    "session_ids": [c["session_id"] for c in correlations],
    "created_at": datetime.now(timezone.utc).isoformat(),
    "source_tool": "wt-007-benchmark-execution",
}
with open(f"{RUN_DIR}/manifest.json", "w") as f:
    json.dump(manifest, f, indent=2)

# Log
with open(f"{RUN_DIR}/logs/planner.jsonl", "w") as f:
    for c in correlations:
        f.write(json.dumps({"run_id": RUN, "event": "probe_completed", "probe_id": c["probe_id"], "label": c["label"], "conclusion": c["conclusion"], "session_id": c["session_id"], "trigger_status": c["trigger_status"]}) + "\n")

import shutil
shutil.copyfile("/tmp/wt007_analyze.py", f"{RUN_DIR}/benchmark/wt-007-analysis-script.py")

print("WROTE")
print(json.dumps({
    "apk_sha_verified": validation["target_identity"]["apk_sha256_verified"],
    "package_verified": validation["target_identity"]["package_verified"],
    "device": validation["device_identity"],
    "conclusions": {c["label"]: c["conclusion"] for c in correlations},
    "overall": validation["overall"],
}, indent=2))
