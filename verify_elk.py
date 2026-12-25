#!/usr/bin/env python3
"""Stdlib-only verification helper for ELK Stack v8.15.3 Phases 2-7."""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

ES_URL = "http://localhost:9200"
KIBANA_URL = "http://localhost:5601"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def http_json(url: str, method: str = "GET", data=None, headers=None, timeout: int = 15):
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8") if not isinstance(data, (bytes, str)) else (
            data.encode("utf-8") if isinstance(data, str) else data
        )
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return exc.code, parsed


def wait_es(timeout_s: int = 180) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            status, body = http_json(f"{ES_URL}/_cluster/health", timeout=5)
            if status == 200 and body.get("status") in ("green", "yellow"):
                print(f"[es] Reachable: status={body.get('status')} cluster={body.get('cluster_name')}")
                return
        except Exception:
            pass
        time.sleep(3)
    print("[es] Timed out waiting for Elasticsearch", file=sys.stderr)
    sys.exit(1)


def apply_template() -> None:
    tmpl_path = os.path.join(BASE_DIR, "index_template.json")
    with open(tmpl_path, "r", encoding="utf-8") as f:
        payload = json.load(f)
    status, body = http_json(f"{ES_URL}/_index_template/auth-logs-template", method="PUT", data=payload)
    if status not in (200, 201):
        print(f"[template] Failed HTTP {status}: {body}", file=sys.stderr)
        sys.exit(1)
    print(f"[template] Applied auth-logs-template: {body}")


def wait_ingest(min_docs: int = 500, timeout_s: int = 240) -> None:
    deadline = time.time() + timeout_s
    count = 0
    kibana_level = "unknown"
    while time.time() < deadline:
        try:
            http_json(f"{ES_URL}/auth-logs-*/_refresh", method="POST", timeout=10)
            st_c, body_c = http_json(f"{ES_URL}/auth-logs-*/_count", timeout=10)
            if st_c == 200:
                count = body_c.get("count", 0)
        except Exception:
            count = 0

        try:
            st_k, body_k = http_json(f"{KIBANA_URL}/api/status", timeout=10)
            if st_k == 200:
                kibana_level = body_k.get("status", {}).get("overall", {}).get("level", "unknown")
        except Exception:
            kibana_level = "unreachable"

        print(f"[poll] auth-logs-* count={count} | kibana={kibana_level}", flush=True)
        if count >= min_docs and kibana_level == "available":
            return
        time.sleep(5)

    print(f"[poll] Timed out: count={count}, kibana={kibana_level}", file=sys.stderr)
    sys.exit(1)


def gate2() -> None:
    http_json(f"{ES_URL}/auth-logs-*/_refresh", method="POST")
    _, total_body = http_json(f"{ES_URL}/auth-logs-*/_count")
    total = total_body.get("count", 0)
    _, fail_body = http_json(f"{ES_URL}/auth-logs-*/_count?q=tags:_grokparsefailure")
    grok_fails = fail_body.get("count", -1)
    _, health_body = http_json(f"{ES_URL}/_cluster/health/auth-logs-*")
    idx_health = health_body.get("status", "unknown")
    _, sample_body = http_json(f"{ES_URL}/auth-logs-*/_search?size=2&sort=@timestamp:desc")
    hits = sample_body.get("hits", {}).get("hits", [])
    print(f"TOTAL_DOCS={total}")
    print(f"GROK_PARSE_FAILURES={grok_fails}")
    print(f"INDEX_HEALTH={idx_health}")
    if hits:
        src = hits[0].get("_source", {})
        print("SAMPLE_DOC=" + json.dumps({
            "@timestamp": src.get("@timestamp"),
            "source_ip": src.get("source_ip"),
            "username": src.get("username"),
            "server_host": src.get("server_host"),
            "auth_status": src.get("auth_status"),
            "event_outcome": src.get("event_outcome"),
            "source_port": src.get("source_port"),
            "process_pid": src.get("process_pid"),
            "tags": src.get("tags"),
        }, indent=2))
    if total < 500 or grok_fails != 0 or idx_health != "green":
        print("[gate2] FAILED", file=sys.stderr)
        sys.exit(1)
    print("[gate2] PASSED")


def get_count() -> None:
    http_json(f"{ES_URL}/auth-logs-*/_refresh", method="POST")
    _, body = http_json(f"{ES_URL}/auth-logs-*/_count")
    print(body.get("count", 0))


def wait_alert(rule_id: str = "7e3b9f10-8c4a-4d2e-b6f5-9a1c3e5d7f02", timeout_s: int = 120) -> None:
    deadline = time.time() + timeout_s
    headers = {"kbn-xsrf": "true"}
    while time.time() < deadline:
        st, body = http_json(f"{KIBANA_URL}/api/alerting/rule/{rule_id}", headers=headers)
        if st != 200:
            print(f"[alert] HTTP {st}: {body}", flush=True)
            time.sleep(10)
            continue
        exec_status = body.get("execution_status", {})
        last_status = exec_status.get("status")
        error = exec_status.get("error")
        alert_status = body.get("alert_status") or {}
        # Check alert summary via rule state / active alerts API
        st_a, alert_hist = http_json(f"{ES_URL}/security-alerts-history/_count")
        hist_count = alert_hist.get("count", 0) if st_a == 200 else 0
        # Also query .internal.alerts-stack.alerts-* or alerting API
        st_s, act_body = http_json(
            f"{KIBANA_URL}/api/alerting/rules/_find?search={rule_id}&search_fields=id",
            headers=headers,
        )
        print(
            f"[alert] exec_status={last_status} error={error} alert_status={alert_status} hist_count={hist_count}",
            flush=True,
        )
        if st_s == 200:
            print(f"[alert] rules_find_count={len(act_body.get('data', []))}", flush=True)
        # Check security-alerts-history docs for 203.0.113.66
        if last_status in ("ok", "active") and hist_count >= 1:
            _, docs = http_json(f"{ES_URL}/security-alerts-history/_search?size=5&sort=@timestamp:desc")
            hits = docs.get("hits", {}).get("hits", [])
            matching = [h["_source"] for h in hits if "203.0.113.66" in json.dumps(h.get("_source", {}))]
            if matching:
                print("[alert] TRIGGERED_FOR_203.0.113.66=" + json.dumps(matching[0], indent=2))
                return
        if last_status == "error":
            print(f"[alert] RULE_ERROR={json.dumps(exec_status, indent=2)}", file=sys.stderr)
            sys.exit(2)
        time.sleep(15)
    print("[alert] Timed out waiting for active alert on 203.0.113.66", file=sys.stderr)
    sys.exit(1)


def audit() -> None:
    required_files = [
        "docker-compose.yml",
        "index_template.json",
        "logstash/pipeline/logstash.conf",
        "generate_logs.py",
        "setup_kibana.py",
        "architecture/multicluster_architecture.mmd",
        "README.md",
    ]
    required_shots = [
        "screenshots/dashboard.png",
        "screenshots/alert_rule.png",
        "screenshots/alert_config.png",
        "screenshots/discover_parsed.png",
        "screenshots/multicluster_architecture.png",
    ]
    ok = True
    print("=== FILES ===")
    for rel in required_files:
        p = os.path.join(BASE_DIR, rel)
        exists = os.path.isfile(p)
        size = os.path.getsize(p) if exists else 0
        status = "PASS" if exists and size > 0 else "FAIL"
        if status == "FAIL":
            ok = False
        print(f"  {status:4}  {rel} ({size} bytes)")

    print("=== SCREENSHOTS ===")
    for rel in required_shots:
        p = os.path.join(BASE_DIR, rel)
        exists = os.path.isfile(p)
        size = os.path.getsize(p) if exists else 0
        status = "PASS" if exists and size > 20480 else "FAIL"
        if status == "FAIL":
            ok = False
        print(f"  {status:4}  {rel} ({size} bytes)")

    print("=== LIVE COUNTS ===")
    try:
        http_json(f"{ES_URL}/auth-logs-*/_refresh", method="POST")
        _, total = http_json(f"{ES_URL}/auth-logs-*/_count")
        _, grok = http_json(f"{ES_URL}/auth-logs-*/_count?q=tags:_grokparsefailure")
        _, hist = http_json(f"{ES_URL}/security-alerts-history/_count")
        _, rule = http_json(
            f"{KIBANA_URL}/api/alerting/rule/7e3b9f10-8c4a-4d2e-b6f5-9a1c3e5d7f02",
            headers={"kbn-xsrf": "true"},
        )
        print(f"  auth-logs-* docs:         {total.get('count', 'N/A')}")
        print(f"  _grokparsefailure docs:   {grok.get('count', 'N/A')}")
        print(f"  security-alerts-history:  {hist.get('count', 'N/A')}")
        print(f"  rule enabled:             {rule.get('enabled', 'N/A')}")
        print(f"  rule execution status:    {rule.get('execution_status', {}).get('status', 'N/A')}")
    except Exception as exc:
        print(f"  Live check failed: {exc}")
        ok = False

    if not ok:
        sys.exit(1)
    print("=== AUDIT PASSED ===")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wait-es", action="store_true")
    parser.add_argument("--apply-template", action="store_true")
    parser.add_argument("--wait-ingest", action="store_true")
    parser.add_argument("--gate2", action="store_true")
    parser.add_argument("--count", action="store_true")
    parser.add_argument("--wait-alert", action="store_true")
    parser.add_argument("--audit", action="store_true")
    args = parser.parse_args()

    if args.wait_es:
        wait_es()
    if args.apply_template:
        apply_template()
    if args.wait_ingest:
        wait_ingest()
    if args.gate2:
        gate2()
    if args.count:
        get_count()
    if args.wait_alert:
        wait_alert()
    if args.audit:
        audit()


if __name__ == "__main__":
    main()
