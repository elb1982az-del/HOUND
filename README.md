# HOUND

HOUND is a defensive detector for machine-like ("agentic") attack behavior on
HTTP/log traffic and on a Linux kernel via eBPF. It scores actors over a
sliding window using one shared alert vocabulary, records tamper-evident
evidence, performs real response actions with safety guards, and exports alerts
to fail2ban, syslog, webhooks and SIEM formats.

All examples use placeholder addresses (`203.0.113.10`, `198.51.100.7`,
`ExampleNet`) only.

## Architecture

- `ebpf/hound.bpf.c` + `ebpf/hound.c` — eBPF programs (kprobes on
  `tcp_v4_connect`, `tcp_v6_connect`, auto-detected `execve`, plus a
  `raw_syscalls:sys_enter` fallback for kernels where networking functions are
  not probeable) loaded with a raw `bpf()` syscall ELF loader, no libbpf/BTF.
  Perf ring buffers feed the userspace sliding-window scorer. Outputs
  `hound.alert.v1` JSON (`source=ebpf`), saves evidence/incident chain, and can
  send alerts to `hound-respond` over a unix socket.
- `http/` — Go module `hound` (stdlib only, GOOS=linux, arm64 + amd64 cross):
  - `internal/engine` shared scoring signals (`probe_sweep`, `error_learning`,
    `cred_velocity`), per-actor isolation and warm-up baseline.
  - `internal/ingest`, `internal/proxy`, `internal/tail`, `internal/replay`
    HTTP proxy inspection and combined/JSON/plain access-log parsing.
  - `internal/evidence` evidence records + SHA-256 `incidents.jsonl` chain.
  - `internal/respond` shared responder (`iptables`/`nft` backends,
    allowlist, TTL cleanup, persisted state, dry-run, kill guards).
  - `internal/export` fail2ban log/optional client, RFC5424 syslog, webhook
    with HMAC-SHA256 and retries/backoff, CEF/JSON SIEM over syslog UDP/TCP.
  - `cmd/hound-http` detector/proxy/tail/replay binary.
  - `cmd/hound-respond` standalone responder (stdin JSONL or unix stream socket).
- `scripts/build.sh` builds eBPF + Go binaries (native arm64 + amd64 cross),
  runs unit tests and `scripts/selftest.sh`.
- `scripts/selftest.sh` end-to-end PASS/FAIL acceptance test with trap cleanup.
- `common/schema.md`, `config.example.json`, `examples/`, `tests/`.

## Build

```sh
cd /opt/HOUND
./scripts/build.sh
```

This produces:

- `bin/hound-ebpf`, `bin/hound.bpf.o`
- `bin/hound-http`, `bin/hound-respond` (arm64 native)
- `bin/hound-http-amd64`, `bin/hound-respond-amd64` (x86_64 cross-compiled)

Manual build commands:

```sh
make -C ebpf
(cd http && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o ../bin/hound-http ./cmd/hound-http)
(cd http && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o ../bin/hound-respond ./cmd/hound-respond)
(cd http && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ../bin/hound-http-amd64 ./cmd/hound-http)
(cd http && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ../bin/hound-respond-amd64 ./cmd/hound-respond)
(cd http && go test ./...)
./scripts/selftest.sh
```

## Usage

Configuration: copy `config.example.json` and adjust thresholds, windows,
response and export options. All detector flags override config defaults.

### hound-http proxy

```sh
./bin/hound-http proxy \
  --proxy-listen 127.0.0.1:18080 \
  --upstream http://127.0.0.1:18081 \
  --config config.example.json \
  --alert-file /tmp/hound-alerts.jsonl \
  --stdout
```

The proxy forwards requests, inspects method/path/query keys/UA/status, records
per-session actor events, emits alerts/evidence, and enforces block (403) /
ratelimit (429 + delay) and closes active connections on `drop_session` when
`--respond` (or `response.enabled`) is active.

### hound-http tail

```sh
# file (follow mode waits cleanly until SIGINT/SIGTERM)
./bin/hound-http tail --file /var/log/nginx/access.log --follow \
  --config config.example.json --alert-file /var/log/hound-alerts.jsonl

# stdin (exits on EOF)
cat /path/access.log | ./bin/hound-http tail --stdout --config config.example.json
```

Supported line formats: combined/nginx/apache, JSON lines, and plain
`path status` fallback (optional IP/method/UA tokens).

### hound-http replay

```sh
./bin/hound-http replay --file examples/access.log \
  --config config.example.json --stdout
```

Scores an existing log once and exits.

### Standalone responder

```sh
# stdin JSONL (exits on EOF)
./bin/hound-http replay --file examples/access.log --stdout --config cfg.json \
  | ./bin/hound-respond --config respond.json --alert-file /tmp/responded.jsonl

# unix stream socket daemon (clean exit on SIGINT/SIGTERM)
./bin/hound-respond --config respond.json --socket /run/hound-respond.sock
./bin/hound-http proxy --proxy-listen :18080 --upstream http://127.0.0.1:18081 \
  --config cfg.json --respond-socket /run/hound-respond.sock
```

### eBPF detector

```sh
# run until SIGINT/SIGTERM
sudo ./bin/hound-ebpf --config config.example.json --alert-file /tmp/ebpf-alerts.jsonl --stdout

# bounded run, send alerts to hound-respond
sudo ./bin/hound-respond --config respond.json --socket /tmp/respond.sock &
sudo ./bin/hound-ebpf --config config.example.json --duration 60 \
  --alert-file /tmp/ebpf-alerts.jsonl --respond-socket /tmp/respond.sock
```

Flags: `--config`, `--alert-file`, `--stdout`, `--duration SECONDS` (0 = run
until signal), `--threshold`, `--window`, `--respond-socket`, `--dry-run`,
`--bpf-obj`. `--dry-run` suppresses dispatching response actions. The eBPF
detector is the only detector that recommends `kill_process`.

## Response actions

Configure under `response` in `config.example.json` (or use `--respond` on
`hound-http` and the standalone `hound-respond`):

- `block` — owned iptables chain `HOUND-INPUT` hooked from `INPUT`, rule
  `-s IP -m comment --comment hound:<alert-id> -j DROP`; nft backend uses inet
  table `hound` with a timeout set `blocklist`; auto-falls back to iptables if
  nft commands fail. Idempotent, persists state, re-applies/cleans on restart.
- `ratelimit` — per-source iptables `hashlimit` rule (or nft limit rule);
  proxy additionally returns 429 with a small delay for throttled sessions.
- `drop_session` — runs `conntrack -D -s IP` when the `conntrack` CLI exists
  (logs absence otherwise), installs an `ESTABLISHED` DROP rule, closes active
  proxy sessions for the IP, and logs details.
- `kill_process` — eBPF alerts only, when `response.kill_process.enabled` or
  `--kill-process` is set. Guards: pid > 1, not self/ancestor, recorded `comm`
  matches `/proc/<pid>/comm`/stat, `/proc/<pid>/stat` field 22 starttime matches
  recorded actor starttime, pid not allowlisted. Refuses/logs on any mismatch
  (PID reuse safety), otherwise sends SIGKILL and logs outcome.

Allowlist defaults to `127.0.0.1`, `::1` plus configured entries; allowlisted
addresses are never blocked/ratelimited/dropped. `dry_run` (config or
`--dry-run`) records planned argv without changing system state. Every action
result (`applied`, `refused`, `failed`, `dry_run`, argv, TTL, unban time) is
recorded in the alert and evidence record. All commands are executed with argv
arrays; no shell interpolation is used.

Examples for each action are driven by `response.signal_actions` in config:

```json
"signal_actions": {
  "probe_sweep": ["block"],
  "error_learning": ["ratelimit"],
  "cred_velocity": ["drop_session"]
}
```

Enable kill for eBPF alerts:

```sh
sudo ./bin/hound-respond --config respond.json --kill-process --socket /run/hound-respond.sock
```

## Evidence and exports

On every alert an evidence record is written BEFORE response actions to
`evidence_dir/<timestamp>-<alert-id>.json` (`0640`), and a chained summary line
to `evidence_dir/incidents.jsonl` with SHA-256 and `prev_hash`. HTTP evidence
contains capped request samples (ts, method, path, query keys, status, UA,
sanitized line), distinct counts, RPS, inter-arrival statistics, window
start/end; eBPF evidence contains pid/comm/starttime and connect/execve events.
Raw passwords/secrets and query values are never written.

Exporters under `export` (any combination, async, failures logged):

- `fail2ban`: appends `<ISO timestamp> <host> hound[pid]: ALERT id=... signal=...
  score=... src=<ip> actor=... evidence_ref=...` to `log_file`; optionally runs
  `fail2ban-client set <jail> banip <ip>` if installed and `use_client` true.
  Ship `examples/fail2ban/filter.d/hound.conf` to
  `/etc/fail2ban/filter.d/hound.conf` and `examples/fail2ban/jail.local` to
  `/etc/fail2ban/jail.local`.
- `syslog`: RFC5424 via local `/dev/log` (fallback stdlib logger), UDP, TCP or
  unix socket; facility configurable (`local0` default, also `authpriv`, etc.).
- `webhook`: HTTP POST `{"alert":..., "evidence":...}` with timeout, retries
  with backoff, optional HMAC-SHA256 `X-Hound-Signature: sha256=<hex>`, custom
  headers.
- `siem`: CEF or JSON over syslog UDP/TCP (`format: "cef"|"json"`), CEF includes
  severity derived from score, `src`, actor, signal names, `evidence_ref`.

## Limits and safety

- Tuned for Linux 4.14+ without BTF/CO-RE/libbpf; uses perf ring buffers and
  raw `bpf()` syscalls. Kernel 4.14 allows one BPF program per tracepoint, so
  attach uses one perf event per tracepoint plus per-CPU BPF_OUTPUT perf events.
- eBPF includes a `raw_syscalls:sys_enter` tracepoint complement to kprobes;
  on kernels with ARM64 PAN where user sockaddr memory cannot be read from the
  syscall tracepoint, connect events carry syscall timing/PID/comm without
  destination port detail, while full port detail is used when kprobes work.
- If the host filter table cannot be replaced (for example due to unrelated
  pinned-bpf rules in a restricted host), the iptables backend falls back to
  the `nat` table and still installs its owned `HOUND-INPUT` chain/INPUT hook;
  the nft backend auto-falls back to iptables when nft netlink/cache fails.
- Detectors are heuristics with 0..100 sliding-window scores; warm-up avoids
  single benign requests alerting. Response actions can disrupt traffic:
  keep `dry_run` while evaluating, maintain the allowlist, and use short TTLs
  for tests. `kill_process` is restricted to verified eBPF actor identity and
  refuses PID reuse/mismatch.
- Recommended log/evidence permissions: run as root for firewall/kill actions,
  protect `evidence_dir` and state files (`0640` records), and keep webhook
  secrets out of public configs.
