# Quiz 4 — Security Data Pipelines lab (Redis + Kafka)

A local practice copy of the Quiz 4 environment. **Practice only** — the graded
quiz uses your instructor's VM, so versions and data may differ.

Containers created (your existing `campus-*` containers are left untouched):

| Container | Image | Purpose |
|-----------|-------|---------|
| `redis-va` | redis:7.4.12 | Redis, empty DB, `127.0.0.1:6379` |
| `kafka`    | apache/kafka:4.3.2 | Kafka broker, bootstrap `kafka:9092` |
| `toolbox`  | python:3.12-slim | python3 + redis lib; holds `threat_detection.py` |

Pre-created pipeline topics: `vulnerability-scans`, `threat-intel`,
`enriched-vulnerabilities`, `remediation-actions` (3 partitions each).

## Run

```powershell
docker compose up -d
```

Stop but keep progress: `docker compose stop` · resume: `docker compose start`
Remove everything (wipes Redis + topics): `docker compose down`

## Entry points (match the quiz)

```bash
# Redis CLI (interactive)
docker exec -it redis-va redis-cli

# Kafka tools
docker exec kafka kafka-topics.sh --bootstrap-server kafka:9092 --list
docker exec -it kafka kafka-console-producer.sh --topic <topic> --bootstrap-server kafka:9092
docker exec -it kafka kafka-console-consumer.sh --topic <topic> --from-beginning --bootstrap-server kafka:9092
```

## Task 3 — running the detector

The quiz's "home directory" is `/root` inside the `toolbox` container.

```bash
# Terminal 1 — inject events
docker exec -it redis-va redis-cli

# Terminal 2 — run the detector (keep it running)
docker exec -it toolbox python3 threat_detection.py
```

The detector uses `SISMEMBER malicious_ips <ip>` for the malicious-IP check and
`INCR` + `EXPIRE` for the 5-minute failed-login window. Alerts are printed and
pushed to the Redis list `alerts` (`LRANGE alerts 0 -1`).

## Notes

- Kafka CLI scripts are on PATH via the compose `PATH` setting, so the quiz's
  bare `kafka-topics.sh` commands work as written.
- If you recreate the Kafka container, the four pipeline topics are gone —
  recreate them with the `kafka-topics.sh --create` commands.
