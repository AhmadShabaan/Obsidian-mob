#!/usr/bin/env python3
"""
threat_detection.py — Quiz 4 real-time threat detector.

Watches the Redis stream `security_events` and raises alerts when:
  1. an event's IP is in the `malicious_ips` set  (checked with SISMEMBER), and
  2. an IP produces >= 3 `login_failure` events within a 5-minute sliding
     window (counted with INCR + EXPIRE).

Alerts are printed AND appended to the Redis list `alerts` (RPUSH), so you can
review them later with:  LRANGE alerts 0 -1
"""

import os
import time
import redis

REDIS_HOST = os.environ.get("REDIS_HOST", "127.0.0.1")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))

STREAM = "security_events"
MALICIOUS_SET = "malicious_ips"
ALERTS_LIST = "alerts"

FAILED_THRESHOLD = 3       # failed logins ...
WINDOW_SECONDS = 300       # ... within this many seconds (5 minutes)

r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)


def raise_alert(message):
    print(f"[ALERT] {message}", flush=True)
    r.rpush(ALERTS_LIST, message)


def handle_event(event_id, fields):
    ip = fields.get("ip")
    event_type = fields.get("event_type", "")
    user = fields.get("user", "")

    # 1) Known malicious IP — single Redis command: SISMEMBER
    if ip and r.sismember(MALICIOUS_SET, ip):
        raise_alert(
            f"Malicious IP {ip} seen in event {event_id} "
            f"(type={event_type}, user={user})"
        )

    # 2) Brute force: 3+ failed logins from the same IP within 5 minutes
    if event_type == "login_failure" and ip:
        key = f"failed_logins:{ip}"
        count = r.incr(key)                 # INCR
        if count == 1:
            r.expire(key, WINDOW_SECONDS)   # EXPIRE (start the 5-min window)
        if count >= FAILED_THRESHOLD:
            raise_alert(
                f"Brute-force attack from {ip}: {count} failed logins "
                f"within {WINDOW_SECONDS // 60} minutes (user={user})"
            )


def main():
    # Wait for Redis to be reachable.
    while True:
        try:
            r.ping()
            break
        except redis.exceptions.ConnectionError:
            time.sleep(1)

    print(
        f"[*] threat_detection.py started — watching '{STREAM}' "
        f"(brute-force threshold = {FAILED_THRESHOLD} in {WINDOW_SECONDS}s)",
        flush=True,
    )

    last_id = "$"  # only new events from now on
    while True:
        resp = r.xread({STREAM: last_id}, block=0, count=10)
        if not resp:
            continue
        for _stream, messages in resp:
            for event_id, fields in messages:
                last_id = event_id
                handle_event(event_id, fields)


if __name__ == "__main__":
    main()
