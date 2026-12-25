#!/usr/bin/env python3
"""Idempotent Kibana 8.15.3 provisioning script (stdlib only).

Creates:
  1. Data View: auth-logs-dv (auth-logs-*, @timestamp)
  2. 4 aggregation-based visualizations (no .keyword suffixes)
  3. Dashboard: ssh-failed-login-dashboard (2x2 grid, Last 24 hours)
  4. Free-tier alerting connector (.index -> security-alerts-history, fallback .server-log)
  5. Index Threshold rule: failed-login-brute-force-rule (>10 failures/5m per source_ip)
"""

import json
import sys
import urllib.error
import urllib.request

KIBANA_URL = "http://localhost:5601"
DATA_VIEW_ID = "auth-logs-dv"
DASHBOARD_ID = "ssh-failed-login-dashboard"
CONNECTOR_ID = "0c8b4e2a-6f1d-4c9b-9a2e-8d7f5c3b1a01"
RULE_ID = "7e3b9f10-8c4a-4d2e-b6f5-9a1c3e5d7f02"
ALERTS_INDEX = "security-alerts-history"

HEADERS = {
    "kbn-xsrf": "true",
    "Content-Type": "application/json",
}


def api(method: str, path: str, payload=None):
    url = f"{KIBANA_URL}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=HEADERS, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return exc.code, parsed


def ensure_kibana_available() -> None:
    st, body = api("GET", "/api/status")
    level = body.get("status", {}).get("overall", {}).get("level")
    if st != 200 or level != "available":
        print(f"[kibana] Not ready: HTTP {st} level={level}", file=sys.stderr)
        sys.exit(1)
    print(f"[kibana] Status: {level}")


def ensure_data_view() -> None:
    st, body = api("GET", f"/api/data_views/data_view/{DATA_VIEW_ID}")
    if st == 200:
        print(f"[data_view] Updating existing {DATA_VIEW_ID}")
        st2, body2 = api(
            "POST",
            f"/api/data_views/data_view/{DATA_VIEW_ID}",
            {
                "data_view": {
                    "title": "auth-logs-*",
                    "name": "Auth Security Logs",
                    "timeFieldName": "@timestamp",
                }
            },
        )
        if st2 not in (200, 201):
            print(f"[data_view] Update failed HTTP {st2}: {body2}", file=sys.stderr)
            sys.exit(1)
        return

    st2, body2 = api(
        "POST",
        "/api/data_views/data_view",
        {
            "data_view": {
                "id": DATA_VIEW_ID,
                "title": "auth-logs-*",
                "name": "Auth Security Logs",
                "timeFieldName": "@timestamp",
            },
            "override": True,
        },
    )
    if st2 not in (200, 201):
        print(f"[data_view] Create failed HTTP {st2}: {body2}", file=sys.stderr)
        sys.exit(1)
    print(f"[data_view] Created {DATA_VIEW_ID}")


def failure_search_source() -> str:
    return json.dumps({
        "query": {"query": 'event_outcome: "failure"', "language": "kuery"},
        "filter": [],
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    })


def upsert_visualization(vis_id: str, title: str, vis_state: dict) -> None:
    payload = {
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": title,
            "version": 1,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": failure_search_source(),
            },
        },
        "references": [
            {
                "id": DATA_VIEW_ID,
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
            }
        ],
    }
    st, body = api("POST", f"/api/saved_objects/visualization/{vis_id}?overwrite=true", payload)
    if st not in (200, 201):
        print(f"[vis:{vis_id}] Failed HTTP {st}: {body}", file=sys.stderr)
        sys.exit(1)
    print(f"[vis] Upserted {vis_id} ({title})")


def ensure_visualizations_and_dashboard() -> None:
    # Panel 1: Failed Login Attempts Over Time (Vertical Histogram, 30m)
    vis1_id = "vis-failed-logins-over-time"
    vis1_state = {
        "title": "Failed Login Attempts Over Time",
        "type": "histogram",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "params": {"customLabel": "Failed Logins"}, "schema": "metric"},
            {
                "id": "2",
                "enabled": True,
                "type": "date_histogram",
                "params": {
                    "field": "@timestamp",
                    "timeRange": {"from": "now-24h", "to": "now"},
                    "useNormalizedEsInterval": False,
                    "scaleMetricValues": False,
                    "interval": "30m",
                    "drop_partials": False,
                    "min_doc_count": 1,
                    "extended_bounds": {},
                    "customLabel": "Time (30m buckets)",
                },
                "schema": "segment",
            },
        ],
        "params": {
            "type": "histogram",
            "grid": {"categoryLines": False},
            "categoryAxes": [{
                "id": "CategoryAxis-1",
                "type": "category",
                "position": "bottom",
                "show": True,
                "style": {},
                "scale": {"type": "linear"},
                "labels": {"show": True, "filter": True, "truncate": 100},
                "title": {},
            }],
            "valueAxes": [{
                "id": "ValueAxis-1",
                "name": "LeftAxis-1",
                "type": "value",
                "position": "left",
                "show": True,
                "style": {},
                "scale": {"type": "linear", "mode": "normal"},
                "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                "title": {"text": "Failed Logins"},
            }],
            "seriesParams": [{
                "show": True,
                "type": "histogram",
                "mode": "stacked",
                "data": {"label": "Failed Logins", "id": "1"},
                "valueAxis": "ValueAxis-1",
                "drawLinesBetweenPoints": True,
                "lineWidth": 2,
                "showCircles": True,
            }],
            "addTooltip": True,
            "addLegend": True,
            "legendPosition": "right",
            "times": [],
            "addTimeMarker": False,
            "labels": {},
            "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
        },
    }
    upsert_visualization(vis1_id, "Failed Login Attempts Over Time", vis1_state)

    # Panel 2: Total Failed Logins (Last 24 Hours) (Metric)
    vis2_id = "vis-total-failed-logins"
    vis2_state = {
        "title": "Total Failed Logins (Last 24 Hours)",
        "type": "metric",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "params": {"customLabel": "Failed Login Attempts"}, "schema": "metric"}
        ],
        "params": {
            "addTooltip": True,
            "addLegend": False,
            "type": "metric",
            "metric": {
                "percentageMode": False,
                "useRanges": False,
                "colorSchema": "Green to Red",
                "metricColorMode": "Labels",
                "colorsRange": [{"from": 0, "to": 10000}],
                "labels": {"show": True},
                "invertColors": False,
                "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 60},
            },
        },
    }
    upsert_visualization(vis2_id, "Total Failed Logins (Last 24 Hours)", vis2_state)

    # Panel 3: Top Source IPs Generating Failed Logins (Horizontal Bar, Top 10)
    vis3_id = "vis-top-source-ips"
    vis3_state = {
        "title": "Top Source IPs Generating Failed Logins",
        "type": "horizontal_bar",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "params": {"customLabel": "Failed Logins"}, "schema": "metric"},
            {
                "id": "2",
                "enabled": True,
                "type": "terms",
                "params": {
                    "field": "source_ip",
                    "orderBy": "1",
                    "order": "desc",
                    "size": 10,
                    "otherBucket": False,
                    "otherBucketLabel": "Other",
                    "missingBucket": False,
                    "missingBucketLabel": "Missing",
                    "customLabel": "Source IP",
                },
                "schema": "segment",
            },
        ],
        "params": {
            "type": "histogram",
            "grid": {"categoryLines": False},
            "categoryAxes": [{
                "id": "CategoryAxis-1",
                "type": "category",
                "position": "left",
                "show": True,
                "style": {},
                "scale": {"type": "linear"},
                "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 200},
                "title": {},
            }],
            "valueAxes": [{
                "id": "ValueAxis-1",
                "name": "LeftAxis-1",
                "type": "value",
                "position": "bottom",
                "show": True,
                "style": {},
                "scale": {"type": "linear", "mode": "normal"},
                "labels": {"show": True, "rotate": 75, "filter": True, "truncate": 100},
                "title": {"text": "Failed Logins"},
            }],
            "seriesParams": [{
                "show": True,
                "type": "histogram",
                "mode": "normal",
                "data": {"label": "Failed Logins", "id": "1"},
                "valueAxis": "ValueAxis-1",
                "drawLinesBetweenPoints": True,
                "lineWidth": 2,
                "showCircles": True,
            }],
            "addTooltip": True,
            "addLegend": True,
            "legendPosition": "right",
            "times": [],
            "addTimeMarker": False,
            "labels": {},
            "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
        },
    }
    upsert_visualization(vis3_id, "Top Source IPs Generating Failed Logins", vis3_state)

    # Panel 4: Unusual Activity & Brute-Force Spikes by Source IP (Stacked Vertical Bar)
    vis4_id = "vis-brute-force-spikes-by-ip"
    vis4_state = {
        "title": "Unusual Activity & Brute-Force Spikes by Source IP",
        "type": "histogram",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "params": {"customLabel": "Failed Logins"}, "schema": "metric"},
            {
                "id": "2",
                "enabled": True,
                "type": "date_histogram",
                "params": {
                    "field": "@timestamp",
                    "timeRange": {"from": "now-24h", "to": "now"},
                    "useNormalizedEsInterval": False,
                    "scaleMetricValues": False,
                    "interval": "15m",
                    "drop_partials": False,
                    "min_doc_count": 1,
                    "extended_bounds": {},
                    "customLabel": "Time (15m buckets)",
                },
                "schema": "segment",
            },
            {
                "id": "3",
                "enabled": True,
                "type": "terms",
                "params": {
                    "field": "source_ip",
                    "orderBy": "1",
                    "order": "desc",
                    "size": 6,
                    "otherBucket": False,
                    "otherBucketLabel": "Other",
                    "missingBucket": False,
                    "missingBucketLabel": "Missing",
                    "customLabel": "Source IP",
                },
                "schema": "group",
            },
        ],
        "params": {
            "type": "histogram",
            "grid": {"categoryLines": False},
            "categoryAxes": [{
                "id": "CategoryAxis-1",
                "type": "category",
                "position": "bottom",
                "show": True,
                "style": {},
                "scale": {"type": "linear"},
                "labels": {"show": True, "filter": True, "truncate": 100},
                "title": {},
            }],
            "valueAxes": [{
                "id": "ValueAxis-1",
                "name": "LeftAxis-1",
                "type": "value",
                "position": "left",
                "show": True,
                "style": {},
                "scale": {"type": "linear", "mode": "normal"},
                "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                "title": {"text": "Failed Logins"},
            }],
            "seriesParams": [{
                "show": True,
                "type": "histogram",
                "mode": "stacked",
                "data": {"label": "Failed Logins", "id": "1"},
                "valueAxis": "ValueAxis-1",
                "drawLinesBetweenPoints": True,
                "lineWidth": 2,
                "showCircles": True,
            }],
            "addTooltip": True,
            "addLegend": True,
            "legendPosition": "right",
            "times": [],
            "addTimeMarker": False,
            "labels": {},
            "thresholdLine": {"show": True, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
        },
    }
    upsert_visualization(vis4_id, "Unusual Activity & Brute-Force Spikes by Source IP", vis4_state)

    panels = [
        {"version": "8.15.3", "type": "visualization", "gridData": {"x": 0, "y": 0, "w": 24, "h": 15, "i": "1"}, "panelIndex": "1", "embeddableConfig": {}, "panelRefName": "panel_0"},
        {"version": "8.15.3", "type": "visualization", "gridData": {"x": 24, "y": 0, "w": 24, "h": 15, "i": "2"}, "panelIndex": "2", "embeddableConfig": {}, "panelRefName": "panel_1"},
        {"version": "8.15.3", "type": "visualization", "gridData": {"x": 0, "y": 15, "w": 24, "h": 15, "i": "3"}, "panelIndex": "3", "embeddableConfig": {}, "panelRefName": "panel_2"},
        {"version": "8.15.3", "type": "visualization", "gridData": {"x": 24, "y": 15, "w": 24, "h": 15, "i": "4"}, "panelIndex": "4", "embeddableConfig": {}, "panelRefName": "panel_3"},
    ]
    references = [
        {"id": vis1_id, "name": "panel_0", "type": "visualization"},
        {"id": vis2_id, "name": "panel_1", "type": "visualization"},
        {"id": vis3_id, "name": "panel_2", "type": "visualization"},
        {"id": vis4_id, "name": "panel_3", "type": "visualization"},
    ]
    dashboard_payload = {
        "attributes": {
            "title": "SSH Failed Login Security Monitor",
            "description": "Monitors SSH failed login trends, top offending source IPs, and brute-force burst spikes over the last 24 hours.",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "syncCursor": True, "syncTooltips": False, "hidePanelTitles": False}),
            "timeRestore": True,
            "timeFrom": "now-24h",
            "timeTo": "now",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []}),
            },
        },
        "references": references,
    }
    st, body = api("POST", f"/api/saved_objects/dashboard/{DASHBOARD_ID}?overwrite=true", dashboard_payload)
    if st not in (200, 201):
        print(f"[dashboard] Failed HTTP {st}: {body}", file=sys.stderr)
        sys.exit(1)
    print(f"[dashboard] Upserted {DASHBOARD_ID}")


def inspect_alerting_types() -> dict:
    st_c, ctypes = api("GET", "/api/actions/connector_types")
    st_r, rtypes = api("GET", "/api/alerting/rule_types")
    ct_ids = [c.get("id") for c in ctypes] if isinstance(ctypes, list) else []
    rt_ids = [r.get("id") for r in rtypes] if isinstance(rtypes, list) else []
    print(f"[inspect] connector_types (HTTP {st_c}): {ct_ids}")
    print(f"[inspect] rule_types (HTTP {st_r}): {len(rt_ids)} types; .index-threshold present={'.index-threshold' in rt_ids}")
    return {"connectors": ct_ids, "rules": rt_ids}


def ensure_connector(available_connectors: list) -> tuple[str, str]:
    # Check if connector already exists
    st, existing = api("GET", f"/api/actions/connector/{CONNECTOR_ID}")
    if st == 200:
        ctype = existing.get("connector_type_id", ".index")
        print(f"[connector] Existing {CONNECTOR_ID} (type={ctype})")
        return CONNECTOR_ID, ctype

    # Primary: .index free-tier connector
    if ".index" in available_connectors:
        payload = {
            "name": "Security Alerts History Index",
            "connector_type_id": ".index",
            "config": {
                "index": ALERTS_INDEX,
                "executionTimeField": "@timestamp",
            },
        }
        st, body = api("POST", f"/api/actions/connector/{CONNECTOR_ID}", payload)
        if st in (200, 201):
            print(f"[connector] Created .index connector {CONNECTOR_ID}")
            return CONNECTOR_ID, ".index"
        print(f"[connector] .index creation returned HTTP {st}: {body}", file=sys.stderr)

    # Fallback: .server-log free-tier connector
    if ".server-log" in available_connectors:
        payload = {
            "name": "Security Alerts Server Log",
            "connector_type_id": ".server-log",
            "config": {},
        }
        st, body = api("POST", f"/api/actions/connector/{CONNECTOR_ID}", payload)
        if st in (200, 201):
            print(f"[connector] Created .server-log fallback connector {CONNECTOR_ID}")
            return CONNECTOR_ID, ".server-log"
        print(f"[connector] .server-log creation failed HTTP {st}: {body}", file=sys.stderr)

    print("[connector] No supported free-tier connector could be created.", file=sys.stderr)
    sys.exit(1)


def build_action_params(connector_type: str) -> dict:
    if connector_type == ".index":
        return {
            "documents": [
                {
                    "rule_name": "{{rule.name}}",
                    "source_ip": "{{context.group}}",
                    "failed_count": "{{context.value}}",
                    "triggered_at": "{{context.date}}",
                    "message": "Brute-force alert: {{rule.name}} — {{context.value}} failed logins from {{context.group}} at {{context.date}}",
                }
            ]
        }
    return {
        "level": "warn",
        "message": "Brute-force alert: {{rule.name}} — {{context.value}} failed logins from {{context.group}} at {{context.date}}",
    }


def ensure_alert_rule(connector_id: str, connector_type: str) -> None:
    params = {
        "index": ["auth-logs-*"],
        "timeField": "@timestamp",
        "aggType": "count",
        "groupBy": "top",
        "termField": "source_ip",
        "termSize": 10,
        "threshold": [10],
        "thresholdComparator": ">",
        "timeWindowSize": 5,
        "timeWindowUnit": "m",
        "filterKuery": 'event_outcome: "failure"',
    }
    actions = [
        {
            "group": "threshold met",
            "id": connector_id,
            "params": build_action_params(connector_type),
        }
    ]
    base_fields = {
        "name": "High Failed Login Activity (Brute-Force Detection)",
        "schedule": {"interval": "1m"},
        "params": params,
        "actions": actions,
        "tags": ["security", "ssh", "brute-force"],
        "notify_when": "onActionGroupChange",
    }

    st, existing = api("GET", f"/api/alerting/rule/{RULE_ID}")
    if st == 200:
        st_u, body_u = api("PUT", f"/api/alerting/rule/{RULE_ID}", base_fields)
        if st_u in (200, 201):
            print(f"[rule] Updated {RULE_ID}")
            api("POST", f"/api/alerting/rule/{RULE_ID}/_enable")
            return
        print(f"[rule] Update HTTP {st_u}: {body_u}", file=sys.stderr)
        sys.exit(1)

    create_payload = dict(base_fields)
    create_payload["rule_type_id"] = ".index-threshold"
    create_payload["consumer"] = "stackAlerts"

    st_c, body_c = api("POST", f"/api/alerting/rule/{RULE_ID}", create_payload)
    if st_c not in (200, 201):
        print(f"[rule] Create failed HTTP {st_c}: {body_c}", file=sys.stderr)
        sys.exit(1)
    print(f"[rule] Created {RULE_ID}")


def verify_gate3() -> None:
    st_d, _ = api("GET", f"/api/saved_objects/dashboard/{DASHBOARD_ID}")
    st_r, rule = api("GET", f"/api/alerting/rule/{RULE_ID}")
    enabled = rule.get("enabled") if st_r == 200 else False
    print(f"[gate3] dashboard HTTP={st_d} | rule HTTP={st_r} enabled={enabled}")
    if st_d != 200 or st_r != 200 or not enabled:
        print("[gate3] FAILED", file=sys.stderr)
        sys.exit(1)
    print("[gate3] PASSED")


def main() -> None:
    ensure_kibana_available()
    ensure_data_view()
    ensure_visualizations_and_dashboard()
    types = inspect_alerting_types()
    connector_id, connector_type = ensure_connector(types["connectors"])
    ensure_alert_rule(connector_id, connector_type)
    verify_gate3()


if __name__ == "__main__":
    main()
