#!/usr/bin/env python3
"""Generate realistic UTC SSH authentication logs for ELK Stack monitoring.

Modes:
  --backfill       Write ~510 chronologically sorted events across the last 24h to logs/auth.log.
  --attack         Append 25 live failed logins from 203.0.113.66 to logs/auth.log (0.2s apart).
  --http-fallback  POST 25 live failed logins from 203.0.113.66 to http://localhost:8080.
"""

import argparse
import os
import random
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "auth.log")
LOGSTASH_HTTP_URL = "http://localhost:8080"

NORMAL_IPS = ["10.0.1.15", "10.0.1.22", "192.168.1.40", "172.16.0.12"]
ATTACKER_IPS = ["185.220.101.45", "45.155.205.99", "91.240.118.172", "198.51.100.77"]
NORMAL_USERS = ["deploy", "devops", "analyst", "ops"]
TARGETED_USERS = ["root", "admin", "ubuntu", "postgres", "oracle", "test"]
BASELINE_HOSTS = ["app-server-01", "app-server-02", "bastion-01", "auth-server-01"]
INVALID_USER_SET = {"ubuntu", "postgres", "oracle", "test", "admin"}


def format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_log_line(ts: datetime, host: str, pid: int, status: str, user: str, ip: str, port: int, invalid: bool = False) -> str:
    user_clause = f"invalid user {user}" if (status == "Failed" and invalid) else user
    return f"{format_utc(ts)} {host} sshd[{pid}]: {status} password for {user_clause} from {ip} port {port} ssh2"


def generate_backfill(seed: int = 42) -> int:
    rng = random.Random(seed)
    now = datetime.now(timezone.utc)
    # Keep baseline events between -24h and -6m so live --attack stands out cleanly in the 5m window.
    window_start = now - timedelta(hours=24)
    window_end = now - timedelta(minutes=6)
    total_seconds = int((window_end - window_start).total_seconds())

    events = []

    # 350 baseline events (~75% Accepted, ~25% Failed)
    for _ in range(350):
        offset = rng.randint(0, total_seconds)
        ts = window_start + timedelta(seconds=offset)
        host = rng.choice(BASELINE_HOSTS)
        pid = rng.randint(1000, 65000)
        port = rng.randint(32768, 60999)
        is_accepted = rng.random() < 0.75
        if is_accepted:
            user = rng.choice(NORMAL_USERS)
            ip = rng.choice(NORMAL_IPS)
            events.append((ts, make_log_line(ts, host, pid, "Accepted", user, ip, port, invalid=False)))
        else:
            if rng.random() < 0.8:
                ip = rng.choice(ATTACKER_IPS)
                user = rng.choice(TARGETED_USERS)
                invalid = user in INVALID_USER_SET and rng.random() < 0.5
            else:
                ip = rng.choice(NORMAL_IPS)
                user = rng.choice(NORMAL_USERS)
                invalid = False
            events.append((ts, make_log_line(ts, host, pid, "Failed", user, ip, port, invalid=invalid)))

    # Spike 1 (~14h ago): 65 failed logins in 10 minutes from 185.220.101.45 targeting bastion-01
    spike1_start = now - timedelta(hours=14)
    for _ in range(65):
        ts = spike1_start + timedelta(seconds=rng.randint(0, 600))
        pid = rng.randint(1000, 65000)
        port = rng.randint(32768, 60999)
        user = rng.choice(TARGETED_USERS)
        invalid = user in INVALID_USER_SET and rng.random() < 0.6
        events.append((ts, make_log_line(ts, "bastion-01", pid, "Failed", user, "185.220.101.45", port, invalid=invalid)))

    # Spike 2 (~4h ago): 95 failed logins in 8 minutes from 45.155.205.99 (70%) and 91.240.118.172 (30%) on auth-server-01
    spike2_start = now - timedelta(hours=4)
    for i in range(95):
        ts = spike2_start + timedelta(seconds=rng.randint(0, 480))
        ip = "45.155.205.99" if i < 67 else "91.240.118.172"
        pid = rng.randint(1000, 65000)
        port = rng.randint(32768, 60999)
        user = rng.choice(TARGETED_USERS)
        invalid = user in INVALID_USER_SET and rng.random() < 0.6
        events.append((ts, make_log_line(ts, "auth-server-01", pid, "Failed", user, ip, port, invalid=invalid)))

    events.sort(key=lambda item: item[0])

    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, "w", encoding="utf-8", newline="\n") as f:
        for _, line in events:
            f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())

    print(f"[backfill] Wrote {len(events)} chronological UTC events to {LOG_PATH}")
    return len(events)


def generate_attack_lines(count: int = 25, delay: float = 0.2):
    rng = random.Random()
    for i in range(count):
        ts = datetime.now(timezone.utc)
        user = "root" if i % 2 == 0 else "admin"
        host = "bastion-01" if i % 2 == 0 else "auth-server-01"
        pid = rng.randint(12000, 64000)
        port = rng.randint(40000, 60999)
        invalid = (user == "admin") and (i % 4 == 1)
        yield make_log_line(ts, host, pid, "Failed", user, "203.0.113.66", port, invalid=invalid)
        if i < count - 1 and delay > 0:
            time.sleep(delay)


def run_attack(write_file: bool, send_http: bool, count: int = 25) -> None:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    lines = []
    if write_file:
        with open(LOG_PATH, "a", encoding="utf-8", newline="\n") as f:
            for line in generate_attack_lines(count=count, delay=0.2):
                f.write(line + "\n")
                f.flush()
                os.fsync(f.fileno())
                lines.append(line)
        print(f"[attack] Appended {len(lines)} live UTC failed login events from 203.0.113.66 to {LOG_PATH}")

    if send_http:
        if not lines:
            lines = list(generate_attack_lines(count=count, delay=0.2))
        sent = 0
        for line in lines:
            req = urllib.request.Request(
                LOGSTASH_HTTP_URL,
                data=line.encode("utf-8"),
                headers={"Content-Type": "text/plain"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    if 200 <= resp.status < 300:
                        sent += 1
                    else:
                        print(f"[http-fallback] Unexpected HTTP {resp.status} for line: {line}", file=sys.stderr)
            except urllib.error.URLError as exc:
                print(f"[http-fallback] POST failed: {exc}", file=sys.stderr)
                sys.exit(1)
        print(f"[http-fallback] Posted {sent}/{len(lines)} live UTC events to {LOGSTASH_HTTP_URL}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate UTC SSH auth logs for ELK Stack monitoring.")
    parser.add_argument("--backfill", action="store_true", help="Write ~510 historical UTC events to logs/auth.log")
    parser.add_argument("--attack", action="store_true", help="Append 25 live failed logins from 203.0.113.66")
    parser.add_argument("--http-fallback", action="store_true", help="POST 25 live failed logins to Logstash HTTP input :8080")
    args = parser.parse_args()

    if not (args.backfill or args.attack or args.http_fallback):
        parser.print_help()
        sys.exit(1)

    if args.backfill:
        generate_backfill()
    if args.attack or args.http_fallback:
        run_attack(write_file=args.attack, send_http=args.http_fallback)


if __name__ == "__main__":
    main()
