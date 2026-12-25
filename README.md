# zetavion_assignment — ELK Stack v8.15.3 Security Monitoring & Multi-Cluster Architecture

A complete local **ELK Stack v8.15.3** security monitoring pipeline for SSH failed login detection, Kibana dashboarding, free-tier alerting with live brute-force trigger verification, and a production-grade **multi-cluster, multi-source, multi-user** architecture blueprint.

---

## 1. Local ELK Stack Architecture

Single-node local deployment in [docker-compose.yml](docker-compose.yml) (Elastic Basic / free features only, zero-TLS local dev, bounded JVM heaps):

| Service | Image | Port(s) | Heap / Settings | Purpose |
|---|---|---|---|---|
| **Elasticsearch** | `elasticsearch:8.15.3` | `9200` | `-Xms1g -Xmx1g`, `discovery.type=single-node`, `xpack.security.enabled=false`, disk watermark disabled | Stores `auth-logs-YYYY.MM.DD` (`1` shard, `0` replicas → `green`) and `security-alerts-history` |
| **Logstash** | `logstash:8.15.3` | `8080` | `-Xms512m -Xmx512m`, `XPACK_MONITORING_ENABLED=false` | Tails `/usr/share/logstash/logs/auth.log` + HTTP fallback on `:8080`, parses with Grok, writes to ES |
| **Kibana** | `kibana:8.15.3` | `5601` | 32+ char encryption keys configured for saved objects, reporting, and security | Data View, 2×2 dashboard, Discover, `.index` alerting connector & `.index-threshold` rule |

### Exact Commands to Reproduce

```powershell
# 1. Generate 510 chronological UTC baseline + spike SSH events across the last 24h
python generate_logs.py --backfill

# 2. Start Elasticsearch first and wait until healthy
docker compose up -d elasticsearch
python verify_elk.py --wait-es

# 3. Apply explicit index template BEFORE starting Logstash
python verify_elk.py --apply-template

# 4. Start Logstash and Kibana, then wait for ingestion (>=500 docs) and Kibana availability
docker compose up -d logstash kibana
python verify_elk.py --wait-ingest
python verify_elk.py --gate2

# 5. Provision Data View, 4 visualizations, dashboard, .index connector, and alert rule
python setup_kibana.py

# 6. Trigger a live SSH brute-force attack (25 failed logins from 203.0.113.66) and verify alert firing
python generate_logs.py --attack
# (If Docker bind-mount polling lags on host, run: python generate_logs.py --http-fallback)
python verify_elk.py --wait-alert

# 7. Run final file, screenshot, and live-count audit
python verify_elk.py --audit
```

> **Note (Windows/PowerShell):** All HTTP calls are executed via Python stdlib (`urllib.request` / `json`) instead of bare `curl` (which aliases to `Invoke-WebRequest` in PowerShell). All project scripts have zero external `pip` dependencies and use UTF-8 with Unix LF (`\n`) endings.

---

## 2. Log Parsing, Timestamp Alignment & Explicit Mappings

### Grok Pipeline ([logstash/pipeline/logstash.conf](logstash/pipeline/logstash.conf))

Logstash runs with `ecs_compatibility => disabled` and parses SSH authentication lines from both `file` (`mode => "tail"`, `start_position => "beginning"`, `sincedb_path => "/dev/null"`) and `http` (port `8080`, `codec => "plain"`):

```text
%{TIMESTAMP_ISO8601:log_timestamp} %{HOSTNAME:server_host} sshd\[%{POSINT:process_pid}\]: (?<auth_status>Failed|Accepted) password for (invalid user )?%{USERNAME:username} from %{IP:source_ip} port %{POSINT:source_port} ssh2
```

Pipeline stages:
1. **`date` filter**: Parses `log_timestamp` (`ISO8601`) directly into `@timestamp` so event time matches true UTC log generation time (`datetime.now(timezone.utc)` formatted as `YYYY-MM-DDTHH:MM:SSZ`).
2. **Conditional outcome tagging**:
   - `auth_status == "Failed"` → adds `event_outcome: "failure"` and tag `failed_login`.
   - `auth_status == "Accepted"` → adds `event_outcome: "success"` and tag `successful_login`.
3. **`mutate` filter**: Converts `source_port` and `process_pid` to `integer` and drops temporary `log_timestamp`.
4. **Parse accuracy**: `_grokparsefailure` count verified at **`0`** across all ingested documents.

### Index Template ([index_template.json](index_template.json))

Applied to `auth-logs-*` with `number_of_shards: 1` and `number_of_replicas: 0` (keeping single-node cluster health `green`):

| Field | ES Type | Notes |
|---|---|---|
| `@timestamp` | `date` | Strict UTC ISO-8601 event timestamp |
| `source_ip` | `ip` | Exact field name used in aggregations/rules (never `.keyword`) |
| `username`, `server_host`, `auth_status`, `event_outcome` | `keyword` | Exact-match filtering and terms aggregations (never `.keyword`) |
| `source_port`, `process_pid` | `integer` | Converted via Logstash `mutate` |
| `message` | `text` | Full original syslog line |

### Parsed Document Verification in Kibana Discover

Filtered to `event_outcome: "failure"` over the last 24 hours (`290` failed login documents), showing the expanded document drawer with explicit field type icons (`ip`, `keyword`, `integer`):

![Discover Parsed Document](screenshots/discover_parsed.png)

---

## 3. Elasticsearch Queries (Query DSL & KQL)

All queries run against exact mapped field names (`source_ip` as `ip`, `username`/`server_host`/`event_outcome` as `keyword`, `@timestamp` as `date`) with zero `.keyword` suffixes. Verified live against `http://localhost:9200/auth-logs-*/_search`:

### Kibana Discover KQL Quick Reference

| Goal | KQL Query |
|---|---|
| All failed SSH logins | `event_outcome: "failure"` |
| Privileged account targeting | `event_outcome: "failure" and username: ("root" or "admin")` |
| External-only failed logins (CIDR on `ip` field) | `event_outcome: "failure" and not source_ip: (10.0.0.0/8 or 172.16.0.0/12 or 192.168.0.0/16)` |
| Specific attack host | `source_ip: "203.0.113.66" and event_outcome: "failure"` |

### Query DSL: Top 5 Offending Source IPs (Last 24h)

```json
POST /auth-logs-*/_search
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        { "term": { "event_outcome": "failure" } },
        { "range": { "@timestamp": { "gte": "now-24h", "lte": "now" } } }
      ]
    }
  },
  "aggs": {
    "top_offending_ips": {
      "terms": { "field": "source_ip", "size": 5 }
    }
  }
}
```

Verified output (`281` failed logins within the rolling 24h window): `45.155.205.99` (`83`), `185.220.101.45` (`74`), `203.0.113.66` (`50`), `91.240.118.172` (`41`), `198.51.100.77` (`13`).

### Query DSL: External-Only `root` / `admin` Failures (CIDR `ip` Filtering)

```json
POST /auth-logs-*/_search
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        { "term": { "event_outcome": "failure" } },
        { "terms": { "username": ["root", "admin"] } }
      ],
      "must_not": [
        { "term": { "source_ip": "10.0.0.0/8" } },
        { "term": { "source_ip": "172.16.0.0/12" } },
        { "term": { "source_ip": "192.168.0.0/16" } }
      ]
    }
  },
  "aggs": {
    "by_user": { "terms": { "field": "username", "size": 5 } },
    "by_host": { "terms": { "field": "server_host", "size": 5 } }
  }
}
```

Verified output: `119` external privileged failures (`admin: 66`, `root: 53`; `auth-server-01: 62`, `bastion-01: 50`, `app-server-02: 4`, `app-server-01: 3`) — and `268` of `290` total failed logins (`92.4%`) originate outside RFC 1918 private ranges.

### Query DSL: 5-Minute Brute-Force Spike Detection (`bucket_selector`)

Mirrors the Kibana `.index-threshold` alert rule logic directly in Elasticsearch Query DSL:

```json
POST /auth-logs-*/_search
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        { "term": { "event_outcome": "failure" } },
        { "range": { "@timestamp": { "gte": "now-24h" } } }
      ]
    }
  },
  "aggs": {
    "by_ip": {
      "terms": { "field": "source_ip", "size": 10 },
      "aggs": {
        "per_5m": {
          "date_histogram": { "field": "@timestamp", "fixed_interval": "5m" },
          "aggs": {
            "only_spikes": {
              "bucket_selector": {
                "buckets_path": { "cnt": "_count" },
                "script": "params.cnt > 10"
              }
            }
          }
        }
      }
    }
  }
}
```

Verified burst buckets (`> 10` failures in `5m`):
- `45.155.205.99`: `46` (`2026-12-25T06:45:00Z`), `14` (`06:50:00Z`)
- `185.220.101.45`: `34` (`2026-12-24T20:45:00Z`), `28` (`20:50:00Z`)
- `203.0.113.66`: `25` (`2026-12-25T10:55:00Z`), `25` (`11:00:00Z`)
- `91.240.118.172`: `16` (`2026-12-25T06:45:00Z`)

---

## 4. Kibana Dashboard & Anomaly Patterns

Dashboard: **`SSH Failed Login Security Monitor`** (`id: ssh-failed-login-dashboard`, `timeRestore: true`, `now-24h` to `now`, 2×2 grid on Kibana's 48-column layout), provisioned via [setup_kibana.py](setup_kibana.py) using aggregation-based `visualization` saved objects linked to Data View `auth-logs-dv`:

1. **Top-Left — Failed Login Attempts Over Time** (`histogram`, `date_histogram` `30m`, filtered `event_outcome: "failure"`):
   - Reveals low-level baseline noise (~1–5 failures per 30m bucket) interrupted by three sharp anomalous burst waves.
2. **Top-Right — Total Failed Logins (Last 24 Hours)** (`metric`, filtered `event_outcome: "failure"`):
   - KPI summary displaying **`290`** failed login attempts (baseline failures + Spike 1 + Spike 2 + two live `--attack` verification waves of 25 events each).
3. **Bottom-Left — Top Source IPs Generating Failed Logins** (`horizontal_bar`, Top 10 `source_ip`, filtered `event_outcome: "failure"`):
   - Immediately surfaces top offending external IPs (`45.155.205.99`, `185.220.101.45`, `203.0.113.66`, `91.240.118.172`, `198.51.100.77`) well ahead of internal baseline hosts (`10.0.1.15`, `10.0.1.22`, `192.168.1.40`, `172.16.0.12`).
4. **Bottom-Right — Unusual Activity & Brute-Force Spikes by Source IP** (stacked `histogram`, `15m` buckets split by Top 6 `source_ip`, red threshold reference line at `10`):
   - **Spike 1 (~14h ago):** `65` failed logins in 10 minutes from `185.220.101.45` targeting `bastion-01`.
   - **Spike 2 (~4h ago):** `95` failed logins in 8 minutes split between `45.155.205.99` (70%) and `91.240.118.172` (30%) targeting `auth-server-01`.
   - **Live Attack Waves (recent):** `25` failed logins each from `203.0.113.66` targeting `root`/`admin`, clearly breaching the red `10`-event threshold line.

![Kibana SSH Failed Login Security Monitor Dashboard](screenshots/dashboard.png)

---

## 5. Brute-Force Alerting & Live Trigger Proof

### Rule Configuration & Threshold Rationale

- **Connector (Free Tier):** `.index` connector (`0c8b4e2a-6f1d-4c9b-9a2e-8d7f5c3b1a01`) writing alert records into `security-alerts-history` (`executionTimeField: "@timestamp"`).
- **Rule:** **`High Failed Login Activity (Brute-Force Detection)`** (`7e3b9f10-8c4a-4d2e-b6f5-9a1c3e5d7f02`, type `.index-threshold`, consumer `stackAlerts`, `enabled: true`).
- **Condition:** `count() > 10` grouped by top `10` `source_ip` over a **`5m` sliding window**, filtered by `filterKuery: 'event_outcome: "failure"'`, evaluated every **`1m`**.
- **Rationale:** Normal internal users occasionally mistype passwords (~1–3 failures in 5 minutes), whereas automated SSH brute-force / credential-stuffing attacks produce high-velocity bursts (>10 attempts/5m from one IP). A 5-minute window evaluated every 1 minute balances rapid detection (sub-minute latency) against low false-positive noise.

> **Kibana 8.15.3 API Compatibility Notes (verified directly against container schemas):**
> - Saved objects with encrypted attributes (alerting connectors & rules) require **UUID** IDs, so deterministic UUIDs are used for both the connector and rule.
> - `.index-threshold` expects **`filterKuery`** (KQL string) rather than `filterQuery` or `filters` (verified from `@kbn/triggers-actions-ui-plugin/server/data/lib/core_query_types.js`).
> - Action timestamp context variable is **`{{context.date}}`** (verified from `index_threshold/action_context.js`).

### Live Alert Execution Evidence

Running `python generate_logs.py --attack` appended `25` UTC failed logins from `203.0.113.66` (zero bind-mount lag; `auth-logs-*` rose from `510` → `535` on first run and `560` after final clean re-trigger). Within 24 seconds, Kibana transitioned the rule to **`active`** and wrote the following document to `security-alerts-history`:

```json
{
  "rule_name": "High Failed Login Activity (Brute-Force Detection)",
  "source_ip": "203.0.113.66",
  "failed_count": "25",
  "triggered_at": "2026-12-25T11:03:20.862Z",
  "message": "Brute-force alert: High Failed Login Activity (Brute-Force Detection) — 25 failed logins from 203.0.113.66 at 2026-12-25T11:03:20.862Z",
  "@timestamp": "2026-12-25T11:03:23.777Z"
}
```

| Active & Recovered Alert Lifecycle | Rule Threshold Condition & Live Spike Preview |
|---|---|
| ![Alert Rule Status](screenshots/alert_rule.png) | ![Alert Rule Configuration](screenshots/alert_config.png) |

---

## 6. Multi-Cluster, Multi-Source, Multi-User Architecture

Source Mermaid definition: [architecture/multicluster_architecture.mmd](architecture/multicluster_architecture.mmd)

![Multi-Cluster ELK Architecture](screenshots/multicluster_architecture.png)

### Key Design Decisions

- **Apache Kafka Buffering (Tier 2):** Decouples heterogeneous log shippers (Filebeat/Winlogbeat, Fluent Bit/Elastic Agent, Syslog/CloudTrail) from Logstash and Elasticsearch. Partitioned topics (`sec-auth`, `app-logs`, `net-flow`) absorb sudden attack spikes or downstream maintenance outages without dropping security events and allow horizontal consumer scaling.
- **Horizontally Scaled Logstash Fleet (Tier 3):** Stateless worker nodes pull from Kafka consumer groups to perform Grok parsing, GeoIP enrichment, PII masking, and deterministic routing (`sec-auth` → Cluster A, `app-logs` → Cluster B).
- **Dedicated Node Role Separation (Tier 4):** Isolates **3× dedicated master-eligible nodes** per cluster (preventing split-brain and protecting cluster state from heavy query/indexing GC pressure) from data tiers.
- **Hot / Warm / Cold ILM:** Recent security data lands on **Hot (SSD)** nodes for fast alerting and dashboard queries, rolls to **Warm** nodes for lower-cost investigations, and archives to **Cold / S3 object storage** for long-term compliance retention.
- **CCS vs. CCR Across Multi-Cluster Topology:**
  - **Cluster A (Prod Security — Region 1)** and **Cluster B (App & Compliance — Region 2)** isolate blast radius, retention SLAs, and regional compliance boundaries.
  - **Cross-Cluster Replication (CCR)** asynchronously mirrors critical security/audit indices to **Cluster C (Central Reporting & DR)** for disaster recovery and local low-latency executive dashboards.
  - **Cross-Cluster Search (CCS)** lets analysts query across Regions 1 & 2 from a single Kibana pane without duplicating bulk raw data.
- **Multi-User Security & Isolation (Tier 5):** Reverse Proxy / ALB enforces **TLS + SSO (SAML/OIDC)** in front of an **HA Kibana cluster**, using **RBAC**, **Document/Field-Level Security (DLS/FLS)**, and isolated **Kibana Spaces**:
  - **SOC Analysts:** Read/investigate `sec-auth`, manage alerts/cases, full IP/user visibility.
  - **DevOps / SRE:** Access `app-logs` and infrastructure telemetry with security indices excluded via DLS.
  - **Read-Only Auditors:** Read-only compliance dashboards with sensitive PII fields masked via FLS.

---

## 7. Repository Deliverables

| Path | Description |
|---|---|
| `docker-compose.yml` | Local ELK Stack v8.15.3 Compose definition |
| `index_template.json` | Explicit mappings & single-node shard settings for `auth-logs-*` |
| `logstash/pipeline/logstash.conf` | File + HTTP ingestion, Grok parsing, UTC `@timestamp`, outcome tagging |
| `generate_logs.py` | Stdlib-only UTC SSH log generator (`--backfill`, `--attack`, `--http-fallback`) |
| `setup_kibana.py` | Idempotent Kibana 8.15.3 provisioning (Data View, 4 visualizations, dashboard, connector, rule) |
| `verify_elk.py` | Stdlib-only verification & audit CLI (`--wait-es`, `--apply-template`, `--wait-ingest`, `--gate2`, `--wait-alert`, `--audit`) |
| `architecture/multicluster_architecture.mmd` | Left-to-right 5-tier Mermaid architecture source |
| `screenshots/dashboard.png` | Full 2×2 Kibana dashboard showing `290` failed logins and brute-force spikes |
| `screenshots/alert_rule.png` | Alert rule page showing `Enabled`, `Succeeded`, `Active`, and `Recovered` alert rows |
| `screenshots/alert_config.png` | Rule threshold condition (`count() > 10` / `5m` / `source_ip`) and live spike chart |
| `screenshots/discover_parsed.png` | Discover filtered to `event_outcome: "failure"` with expanded parsed document |
| `screenshots/multicluster_architecture.png` | Rendered high-resolution multi-cluster architecture diagram |
