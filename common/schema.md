# HOUND schemas and signals

All examples use placeholder addresses only (`203.0.113.10`, `198.51.100.7`,
`ExampleNet`).

## Alert JSON (`hound.alert.v1`)

Alerts are written as one JSON object per line (JSONL) to stdout and/or
`--alert-file`.

```json
{
  "schema": "hound.alert.v1",
  "id": "6f1c2d3e4a5b6c7d8e9f0a1b",
  "timestamp": "2026-01-01T00:00:01.500Z",
  "source": "http",
  "actor": {
    "type": "ip",
    "ip": "203.0.113.10",
    "ua": "python-requests/2.31",
    "ua_family": "python",
    "pid": 0,
    "comm": "",
    "starttime": 0
  },
  "signals": [
    {
      "name": "probe_sweep",
      "score": 85,
      "details": {"sequential_numeric_paths": 8, "rps": 12.0}
    }
  ],
  "score": 85,
  "threshold": 70,
  "window": {
    "start": "2026-01-01T00:00:00Z",
    "end": "2026-01-01T00:00:01.500Z",
    "seconds": 1.5
  },
  "evidence_ref": "/var/lib/hound/evidence/20260101T000001.500Z-6f1c2d3e4a5b6c7d8e9f0a1b.json",
  "recommended_actions": ["block"],
  "response": [
    {
      "action": "block",
      "status": "applied",
      "backend": "iptables",
      "target": "203.0.113.10",
      "args": ["iptables", "-w", "-t", "filter", "-A", "HOUND-INPUT", "..."],
      "ttl_seconds": 600,
      "unban_at": "2026-01-01T00:10:01Z",
      "timestamp": "2026-01-01T00:00:01.501Z"
    }
  ]
}
```

Fields:

- `schema`: always `hound.alert.v1`.
- `id`: unique alert identifier; appears in evidence filename, response logs and exports.
- `timestamp`: RFC3339 UTC time of detection.
- `source`: `http` or `ebpf`.
- `actor`: for HTTP `{type:"ip", ip, ua, ua_family}`; for eBPF
  `{type:"pid", pid, comm, starttime}`. `starttime` is `/proc/<pid>/stat`
  field 22.
- `signals`: zero or more `{name, score, details}` with `score` 0..100.
- `score`: sum of signal scores capped at 100.
- `threshold`: active alert threshold (default 70).
- `window`: sliding window `{start, end, seconds}` (RFC3339, default 10s).
- `evidence_ref`: path to the evidence record written before response actions.
- `recommended_actions`: response recommendations. `kill_process` is only ever
  recommended by the eBPF detector.
- `response`: appended action results (`applied`, `refused`, `failed`,
  `dry_run`) including exact argv arrays, TTL and unban time.

Raw passwords/secrets and query values are never included in alerts or
evidence. Only query parameter key names and hashed credential identifiers are
retained internally.

## Evidence JSON (`hound.evidence.v1`)

Saved to `evidence_dir/<compacted-timestamp>-<alert-id>.json` with mode `0640`
before response actions run.

```json
{
  "schema": "hound.evidence.v1",
  "alert_id": "6f1c2d3e4a5b6c7d8e9f0a1b",
  "source": "http",
  "timestamp": "2026-01-01T00:00:01.500Z",
  "actor": {"type": "ip", "ip": "203.0.113.10", "ua_family": "python"},
  "signals": [],
  "score": 85,
  "window": {"start": "...", "end": "...", "seconds": 1.5},
  "http": {
    "samples": [
      {
        "ts": "2026-01-01T00:00:00.100Z",
        "method": "GET",
        "path": "/item/1",
        "query_keys": [],
        "status": 404,
        "ua": "python-requests/2.31",
        "line": "GET /item/1 404"
      }
    ],
    "distinct_paths": 8,
    "distinct_query_keys": 2,
    "rps": 12.0,
    "inter_arrival": {"count": 7, "min_ms": 5.0, "max_ms": 80.0, "avg_ms": 30.0},
    "status_counts": {"404": 8},
    "raw_path_line": "GET /login?password&username 401"
  },
  "ebpf": {
    "pid": 4242,
    "comm": "scanner",
    "starttime": 123456,
    "events": [
      {"ts": "2026-01-01T00:00:00.100Z", "dst_ip": "203.0.113.10", "dst_port": 443, "result": "attempt", "event_type": "connect"}
    ]
  },
  "response": []
}
```

HTTP records cap samples at 200 and include `ts, method, path, query_keys,
status, ua, line` where `line` is a sanitized `METHOD /path?key1&key2 STATUS`
string with no values. eBPF records include `pid/comm/starttime` and capped
connect/execve events.

### Incident hash chain

`evidence_dir/incidents.jsonl` receives one summary line per incident:

```json
{"timestamp":"...","alert_id":"...","evidence_file":"/path/evidence.json","sha256":"<hex sha256 of record file>","prev_hash":"<previous line sha256 or empty>"}
```

The SHA-256 is of the final evidence record file (after response results are
recorded); `prev_hash` links to the previous line's `sha256`.

## Signals (identical names in both detectors)

Scores are per actor over the sliding window; an actor is an HTTP source
IP + UA family, or an eBPF PID. A warm-up baseline prevents a single normal
request from alerting.

### `probe_sweep`

Many distinct endpoints/ports per second from one actor.

- HTTP: distinct paths, distinct query keys, sequential numeric path suffixes
  (`/item/1`, `/item/2`, ...), 404/403 concentration, request velocity vs
  baseline.
- eBPF: distinct destination ports/hosts and connect rate per PID (plus connect
  bursts when only syscall-level events are available).

### `error_learning`

Shape changes immediately after errors; runs of 400/401/403/404 then a
success-shaped retry; parameter-name guessing.

- HTTP: error run followed by 2xx, multiple error-to-success shape changes,
  many query keys on failing requests, repeated path with varying parameters.
- eBPF: rapid retry bursts to the same host/different ports (service
  fingerprinting) or connect bursts after `execve`.

### `cred_velocity`

Auth-path requests (`login`, `signin`, `token`, `auth`, `oauth`, `session`,
etc.) answered 401/403 at machine rate with high username/password
cardinality. Credential values are hashed and never emitted.

- eBPF: burst of connects to the same/different ports after `execve` from one
  process.

## Response actions

- `block`: source IP added to owned chain `HOUND-INPUT` (`-s IP -m comment
  --comment hound:<alert-id> -j DROP`), hooked from `INPUT`; nft backend uses
  inet table `hound` + timeout set `blocklist`, auto-falling back to iptables.
- `ratelimit`: source IP throttled with iptables `hashlimit` (per-src
  rate/burst) or nft limit rule; proxy additionally returns 429 with a small
  delay for active throttled actor sessions.
- `drop_session`: removes existing conntrack sessions with `conntrack -D -s IP`
  when the CLI is present (otherwise logs absence), always installs an
  `ESTABLISHED` DROP rule, and closes active proxy connections for the IP.
- `kill_process`: eBPF-sourced alerts only when enabled (`response.kill_process.enabled`
  or `--kill-process`). Guards: `pid > 1`, not self/ancestor, `comm` matches
  recorded `actor.comm`, `/proc/<pid>/stat` starttime matches recorded
  `actor.starttime`, PID not allowlisted. Requires evidence match; refuses and
  logs on mismatch (PID reuse safety), then sends SIGKILL and records outcome.

Allowlisted addresses (default `127.0.0.1`, `::1`) are never blocked,
ratelimited or dropped. `dry_run` plans actions without changing system state.
TTL-expired actions are removed by the cleanup timer; persisted state is
re-applied/cleaned on restart.
