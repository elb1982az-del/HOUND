#!/usr/bin/env bash
# HOUND end-to-end machine-checkable selftest.
# Always cleans up test iptables chain/rules, processes, sockets and temp files.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PASS=0
FAIL=0
PIDS=()
TMP="$(mktemp -d /tmp/hound-selftest.XXXXXX)"

pass() { PASS=$((PASS + 1)); echo "PASS: $1"; }
fail() { FAIL=$((FAIL + 1)); echo "FAIL: $1"; }
check() {
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

cleanup_iptables() {
  for t in filter nat; do
    # Remove only our own INPUT jump(s) and owned chain.
    for _ in 1 2 3 4; do
      iptables -w -t "$t" -C INPUT -j HOUND-INPUT >/dev/null 2>&1 || break
      iptables -w -t "$t" -D INPUT -j HOUND-INPUT >/dev/null 2>&1 || break
    done
    if iptables -w -t "$t" -L HOUND-INPUT -n >/dev/null 2>&1; then
      iptables -w -t "$t" -F HOUND-INPUT >/dev/null 2>&1
      iptables -w -t "$t" -X HOUND-INPUT >/dev/null 2>&1
    fi
  done
}

cleanup_trace() {
  if [ -d /sys/kernel/tracing/events/hound ]; then
    for d in /sys/kernel/tracing/events/hound/*; do
      [ -f "$d/enable" ] && echo 0 > "$d/enable" 2>/dev/null
    done
  fi
  if [ -f /sys/kernel/tracing/kprobe_events ]; then
    grep -E '^[pr].*:hound/' /sys/kernel/tracing/kprobe_events 2>/dev/null | while read -r line; do
      grp="${line#*:}"
      grp="${grp%% *}"
      echo "-:$grp" >> /sys/kernel/tracing/kprobe_events 2>/dev/null
    done
  fi
}

cleanup() {
  set +e
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  sleep 0.2
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
  done
  wait 2>/dev/null
  cleanup_trace
  cleanup_iptables
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

wait_tcp() {
  local port="$1"
  for _ in $(seq 1 50); do
    python3 -c "import socket,sys
s=socket.socket(); s.settimeout(0.2)
try:
 s.connect(('127.0.0.1',$port)); sys.exit(0)
except Exception:
 sys.exit(1)
finally:
 s.close()" && return 0
    sleep 0.1
  done
  return 1
}

wait_file() {
  local f="$1"
  for _ in $(seq 1 60); do
    [ -e "$f" ] && return 0
    sleep 0.1
  done
  return 1
}

cleanup_iptables

########################################
echo "=== 1. build binaries ==="
make -C ebpf >/dev/null 2>&1
BUILD_OK=1
(cd http && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o ../bin/hound-http ./cmd/hound-http) || BUILD_OK=0
(cd http && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o ../bin/hound-respond ./cmd/hound-respond) || BUILD_OK=0
(cd http && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ../bin/hound-http-amd64 ./cmd/hound-http) || BUILD_OK=0
(cd http && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ../bin/hound-respond-amd64 ./cmd/hound-respond) || BUILD_OK=0
check "build ebpf + Go native/amd64 binaries" test "$BUILD_OK" = 1
check "hound-http executable arm64" bash -c "test -x bin/hound-http && file bin/hound-http | grep -q 'ARM aarch64'"
check "hound-respond executable arm64" bash -c "test -x bin/hound-respond && file bin/hound-respond | grep -q 'ARM aarch64'"
check "hound-http-amd64 executable x86-64" bash -c "test -x bin/hound-http-amd64 && file bin/hound-http-amd64 | grep -q 'x86-64'"
check "hound-respond-amd64 executable x86-64" bash -c "test -x bin/hound-respond-amd64 && file bin/hound-respond-amd64 | grep -q 'x86-64'"
check "hound-ebpf executable" bash -c "test -x bin/hound-ebpf && file bin/hound-ebpf | grep -Eq 'ARM aarch64|x86-64'"

########################################
echo "=== 2. hound-http proxy detection + evidence + benign isolation ==="
UP_PORT=$(free_port)
PROXY_PORT=$(free_port)
mkdir -p "$TMP/evidence-proxy"
cat > "$TMP/proxy-config.json" <<EOF
{
  "threshold": 70,
  "window_seconds": 10,
  "warmup_requests": 3,
  "response": {
    "enabled": true,
    "dry_run": false,
    "min_score": 70,
    "ttl_seconds": 2,
    "backend": "iptables",
    "state_file": "$TMP/proxy-state.json",
    "allowlist": ["127.0.0.1", "::1"],
    "actions": ["block"],
    "signal_actions": {},
    "ratelimit": {"rate": "5/sec", "burst": 10},
    "kill_process": {"enabled": false}
  },
  "export": {
    "evidence_dir": "$TMP/evidence-proxy",
    "fail2ban": {"enabled": false},
    "syslog": {"enabled": false},
    "webhook": {"enabled": false},
    "siem": {"enabled": false}
  }
}
EOF
python3 tests/dummy_upstream.py --port "$UP_PORT" >"$TMP/upstream.log" 2>&1 &
UP_PID=$!; PIDS+=("$UP_PID")
sleep 0.2
./bin/hound-http proxy --proxy-listen "127.0.0.1:$PROXY_PORT" --upstream "http://127.0.0.1:$UP_PORT" \
  --config "$TMP/proxy-config.json" --alert-file "$TMP/proxy-alerts.jsonl" >"$TMP/proxy.out" 2>"$TMP/proxy.log" &
PROXY_PID=$!; PIDS+=("$PROXY_PID")
check "proxy listening on 127.0.0.1:$PROXY_PORT" wait_tcp "$PROXY_PORT"
python3 tests/attacker.py --proxy "127.0.0.1:$PROXY_PORT" >"$TMP/attacker.log" 2>&1
python3 tests/benign.py --proxy "127.0.0.1:$PROXY_PORT" >"$TMP/benign.log" 2>&1
sleep 0.4
TMP="$TMP" python3 - <<'PY'
import glob, hashlib, json, os, sys
tmp = os.environ["TMP"]
alerts = [json.loads(l) for l in open(os.path.join(tmp, "proxy-alerts.jsonl")) if l.strip()]
assert alerts, "no proxy alerts"
names = set()
for a in alerts:
    assert a["schema"] == "hound.alert.v1"
    assert a["id"] and a["timestamp"] and a["source"] == "http"
    for k in ("actor", "signals", "score", "threshold", "window", "evidence_ref", "recommended_actions"):
        assert k in a, k
    assert a["score"] >= a["threshold"]
    assert a["window"]["start"] and a["window"]["end"]
    assert a["actor"]["ip"] == "127.0.0.1"
    assert a["actor"]["ua_family"] != "browser", "benign browser alerted: %r" % a
    assert "kill_process" not in a["recommended_actions"], "http alert recommended kill_process"
    assert os.path.isfile(a["evidence_ref"]), a["evidence_ref"]
    assert (os.stat(a["evidence_ref"]).st_mode & 0o777) == 0o640
    for s in a["signals"]:
        assert s["name"] in ("probe_sweep", "error_learning", "cred_velocity")
        assert 0 < s["score"] <= 100
        names.add(s["name"])
assert {"probe_sweep", "error_learning", "cred_velocity"} <= names, names
# Benign browser traffic produced no alert at all.
assert not any(a["actor"].get("ua_family") == "browser" for a in alerts)
# Evidence checks: exact samples + window + no raw secrets + hash chain.
ev_files = glob.glob(os.path.join(tmp, "evidence-proxy", "*.json"))
assert ev_files, "no evidence files"
found_item = found_login = False
for f in ev_files:
    rec = json.load(open(f))
    assert rec["schema"] == "hound.evidence.v1"
    assert rec["window"]["start"] and rec["window"]["end"]
    assert "seconds" in rec["window"]
    http = rec["http"]
    assert http["samples"] and len(http["samples"]) <= 200
    for key in ("distinct_paths", "distinct_query_keys", "rps", "inter_arrival", "status_counts"):
        assert key in http, key
    for s in http["samples"]:
        for k in ("ts", "method", "path", "query_keys", "status", "ua", "line"):
            assert k in s, k
        assert "password=" not in s["line"]
    raw = open(f).read()
    for secret in ("pass10", "pass20", "pass30", "pass40", "pass50", "pass60"):
        assert secret not in raw, "raw password leaked"
    if any(s["path"] == "/item/1" for s in http["samples"]):
        found_item = True
    if any(s["path"] == "/login" for s in http["samples"]):
        found_login = True
assert found_item and found_login, (found_item, found_login)
lines = [json.loads(l) for l in open(os.path.join(tmp, "evidence-proxy", "incidents.jsonl")) if l.strip()]
assert lines, "no incident lines"
prev = ""
for l in lines:
    assert l["prev_hash"] == prev, "prev_hash chain broken"
    h = hashlib.sha256(open(l["evidence_file"], "rb").read()).hexdigest()
    assert h == l["sha256"], "sha256 mismatch"
    prev = h
print("proxy checks ok")
PY
check "proxy alerts contain all 3 signals + evidence window/samples + chain + benign isolated" test $? -eq 0
# clean proxy stop (and check clean SIGTERM exit)
kill -TERM "$PROXY_PID" 2>/dev/null
wait "$PROXY_PID"; PROXY_RC=$?
check "proxy exits cleanly on SIGTERM" test "$PROXY_RC" = 0
kill -TERM "$UP_PID" 2>/dev/null; wait "$UP_PID" 2>/dev/null

########################################
echo "=== 3. response actions (replay -> hound-respond, iptables, guards) ==="
mkdir -p "$TMP/evidence-resp"
cat > "$TMP/replay-config.json" <<EOF
{
  "threshold": 70,
  "window_seconds": 10,
  "warmup_requests": 3,
  "response": {"enabled": false},
  "export": {"evidence_dir": "$TMP/evidence-resp"}
}
EOF
cat > "$TMP/respond-config.json" <<EOF
{
  "threshold": 70,
  "window_seconds": 10,
  "response": {
    "enabled": true,
    "dry_run": false,
    "min_score": 70,
    "ttl_seconds": 3,
    "backend": "iptables",
    "state_file": "$TMP/state-resp.json",
    "allowlist": ["127.0.0.1", "::1"],
    "actions": ["block"],
    "signal_actions": {
      "probe_sweep": ["block"],
      "cred_velocity": ["drop_session"],
      "error_learning": ["ratelimit"]
    },
    "ratelimit": {"rate": "10/sec", "burst": 5},
    "drop_session": {"enabled": true},
    "kill_process": {"enabled": false}
  },
  "export": {"evidence_dir": "$TMP/evidence-resp"}
}
EOF
python3 tests/gen_log.py --out "$TMP/synth-all.log" --ip 198.51.100.7 --format combined --pattern all --count 1
SOCK="$TMP/respond.sock"
./bin/hound-respond --config "$TMP/respond-config.json" --socket "$SOCK" --alert-file "$TMP/resp-alerts.jsonl" >"$TMP/respond.out" 2>"$TMP/respond.log" &
RESP_PID=$!; PIDS+=("$RESP_PID")
check "hound-respond unix socket ready" wait_file "$SOCK"
./bin/hound-http replay --config "$TMP/replay-config.json" --file "$TMP/synth-all.log" \
  --respond-socket "$SOCK" --alert-file "$TMP/replay-alerts.jsonl" >"$TMP/replay.out" 2>"$TMP/replay.log"
sleep 0.5

ipt_table() {
  for t in filter nat; do
    if iptables -w -t "$t" -L HOUND-INPUT -n >/dev/null 2>&1; then echo "$t"; return 0; fi
  done
  return 1
}
TBL=$(ipt_table || true)
check "HOUND-INPUT chain exists" test -n "$TBL"
RULES="$(iptables -w -t "${TBL:-filter}" -S HOUND-INPUT 2>/dev/null || true)"
INPUT_RULES="$(iptables -w -t "${TBL:-filter}" -S INPUT 2>/dev/null || true)"
check "HOUND-INPUT hooked from INPUT" bash -c "echo \"\$1\" | grep -q -- '-j HOUND-INPUT'" _ "$INPUT_RULES"
check "block rule installed for 198.51.100.7 with hound comment" bash -c "echo \"\$1\" | grep -q -- '-s 198.51.100.7' && echo \"\$1\" | grep -q 'DROP' && echo \"\$1\" | grep -q 'hound:'" _ "$RULES"
check "ratelimit hashlimit rule installed" bash -c "echo \"\$1\" | grep -q '198.51.100.7' && echo \"\$1\" | grep -q 'hashlimit'" _ "$RULES"
check "drop_session ESTABLISHED drop rule installed" bash -c "echo \"\$1\" | grep -q '198.51.100.7' && echo \"\$1\" | grep -q 'conntrack' && echo \"\$1\" | grep -q 'ESTABLISHED'" _ "$RULES"
check "ban persisted in state file" bash -c "test -s '$TMP/state-resp.json' && grep -q '198.51.100.7' '$TMP/state-resp.json'"
check "response applied logged with evidence correlation" bash -c "grep -q 'action=block status=applied' '$TMP/respond.log' && grep -q '198.51.100.7' '$TMP/respond.log'"
check "replay evidence_ref correlated in response alert" bash -c "python3 -c 'import json,sys; a=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]; assert any(x.get(\"response\") and any(r[\"status\"]==\"applied\" for r in x[\"response\"]) for x in a)' '$TMP/resp-alerts.jsonl'"
# Wait for TTL auto-unban cleanup.
UNBANNED=0
for _ in $(seq 1 40); do
  if ! iptables -w -t "${TBL:-filter}" -S HOUND-INPUT 2>/dev/null | grep -q '198.51.100.7'; then UNBANNED=1; break; fi
  sleep 0.25
done
check "TTL cleanup removes block/ratelimit/drop_session rules" test "$UNBANNED" = 1
check "unban logged" bash -c "grep -q 'unban' '$TMP/respond.log'"

# Allowlisted 127.0.0.1 never blocked.
python3 tests/gen_log.py --out "$TMP/synth-allow.log" --ip 127.0.0.1 --format json --pattern probe --count 1
./bin/hound-http replay --config "$TMP/replay-config.json" --file "$TMP/synth-allow.log" \
  --respond-socket "$SOCK" --alert-file "$TMP/allow-alerts.jsonl" >"$TMP/allow.out" 2>"$TMP/allow.log"
sleep 0.4
check "allowlisted 127.0.0.1 refused" bash -c "python3 -c 'import json,sys; a=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]; assert a; assert any(r[\"status\"]==\"refused\" and \"allowlist\" in r.get(\"reason\",\"\") for x in a for r in x.get(\"response\",[]))' '$TMP/allow-alerts.jsonl'"
check "allowlisted 127.0.0.1 has no iptables rule" bash -c "! iptables -w -t '${TBL:-filter}' -S HOUND-INPUT 2>/dev/null | grep -q '127.0.0.1'"

# Dry-run changes nothing.
SOCK2="$TMP/respond-dry.sock"
cat > "$TMP/dry-config.json" <<EOF
{
  "threshold": 70,
  "window_seconds": 10,
  "response": {
    "enabled": true, "dry_run": true, "min_score": 70, "ttl_seconds": 30,
    "backend": "iptables", "state_file": "$TMP/state-dry.json",
    "allowlist": ["127.0.0.1"], "actions": ["block"],
    "ratelimit": {"rate": "10/sec", "burst": 5},
    "kill_process": {"enabled": false}
  },
  "export": {"evidence_dir": "$TMP/evidence-resp"}
}
EOF
./bin/hound-respond --config "$TMP/dry-config.json" --dry-run --socket "$SOCK2" --alert-file "$TMP/dry-out.jsonl" >"$TMP/dry.out" 2>"$TMP/dry.log" &
DRY_PID=$!; PIDS+=("$DRY_PID")
check "dry-run responder socket ready" wait_file "$SOCK2"
python3 tests/gen_log.py --out "$TMP/synth-dry.log" --ip 198.51.100.7 --format plain --pattern cred --count 1
./bin/hound-http replay --config "$TMP/replay-config.json" --file "$TMP/synth-dry.log" \
  --respond-socket "$SOCK2" --alert-file "$TMP/dry-replay.jsonl" >/dev/null 2>&1
sleep 0.4
check "dry_run reports dry_run status" bash -c "grep -q '\"status\":\"dry_run\"' '$TMP/dry-out.jsonl'"
check "dry_run changes no iptables rules/state" bash -c "! iptables -w -t '${TBL:-filter}' -S HOUND-INPUT 2>/dev/null | grep -q '198.51.100.7' && (! test -s '$TMP/state-dry.json' || ! grep -q '198.51.100.7' '$TMP/state-dry.json')"
kill -TERM "$DRY_PID" 2>/dev/null; wait "$DRY_PID" 2>/dev/null
kill -TERM "$RESP_PID" 2>/dev/null; wait "$RESP_PID" 2>/dev/null

# Kill-process guards + actual kill of spawned dummy process.
sleep 300 >/dev/null 2>&1 &
DUMMY_PID=$!; PIDS+=("$DUMMY_PID")
sleep 0.1
TMP="$TMP" DUMMY_PID="$DUMMY_PID" python3 - <<'PY'
import json, os
tmp = os.environ["TMP"]
pid = int(os.environ["DUMMY_PID"])
stat = open(f"/proc/{pid}/stat").read()
rp = stat.rfind(")")
fields = stat[rp+2:].split()
comm = stat[stat.find("(")+1:rp]
starttime = int(fields[19])
base = {"schema":"hound.alert.v1","timestamp":"2026-12-24T00:00:00Z","source":"ebpf",
        "signals":[{"name":"probe_sweep","score":90,"details":{}}],"score":95,"threshold":70,
        "window":{"start":"2026-12-24T00:00:00Z","end":"2026-12-24T00:00:00Z","seconds":1},
        "evidence_ref":"","recommended_actions":["kill_process"]}
def alert(aid, apid, acomm, ast):
    a = dict(base)
    a["id"] = aid
    a["actor"] = {"type":"pid","pid":apid,"comm":acomm,"starttime":ast}
    return a
alerts = [
    alert("kill-guard-pid1", 1, "init", 1),
    alert("kill-guard-mismatch", pid, comm, starttime + 999999),
    alert("kill-ok", pid, comm, starttime),
]
with open(os.path.join(tmp, "kill-alerts.jsonl"), "w") as f:
    for a in alerts:
        f.write(json.dumps(a) + "\n")
open(os.path.join(tmp, "dummy-meta.json"), "w").write(json.dumps({"pid":pid, "comm":comm, "starttime":starttime}))
PY
cat > "$TMP/kill-config.json" <<EOF
{
  "threshold": 70,
  "window_seconds": 10,
  "response": {
    "enabled": true, "dry_run": false, "min_score": 70, "ttl_seconds": 5,
    "backend": "iptables", "state_file": "$TMP/state-kill.json",
    "allowlist": ["127.0.0.1"], "actions": ["kill_process"],
    "kill_process": {"enabled": true}
  },
  "export": {"evidence_dir": "$TMP/evidence-resp"}
}
EOF
./bin/hound-respond --config "$TMP/kill-config.json" --alert-file "$TMP/kill-out.jsonl" \
  < "$TMP/kill-alerts.jsonl" >"$TMP/kill.out" 2>"$TMP/kill.log"
KILL_RC=$?
check "kill_process stdin responder exits cleanly on EOF" test "$KILL_RC" = 0
sleep 0.2
check "kill guard refuses pid 1" bash -c "python3 -c 'import json,sys; a=[json.loads(l) for l in open(sys.argv[1])]; x=[z for z in a if z[\"id\"]==\"kill-guard-pid1\"][0]; assert x[\"response\"][0][\"status\"]==\"refused\" and \"pid guard\" in x[\"response\"][0][\"reason\"]' '$TMP/kill-out.jsonl'"
check "kill guard refuses starttime mismatch (PID reuse safety)" bash -c "python3 -c 'import json,sys; a=[json.loads(l) for l in open(sys.argv[1])]; x=[z for z in a if z[\"id\"]==\"kill-guard-mismatch\"][0]; assert x[\"response\"][0][\"status\"]==\"refused\" and \"starttime mismatch\" in x[\"response\"][0][\"reason\"]' '$TMP/kill-out.jsonl'"
check "kill_process kills matching dummy process" bash -c "python3 -c 'import json,os,sys
meta=json.load(open(sys.argv[1])); pid=meta[\"pid\"]
alive=os.path.exists(\"/proc/%d\"%pid)
if alive:
 st=open(\"/proc/%d/stat\"%pid).read(); fields=st[st.rfind(\")\")+2:].split(); alive = fields[0] != \"Z\"
assert not alive, \"dummy still alive\"
a=[json.loads(l) for l in open(sys.argv[2])]
x=[z for z in a if z[\"id\"]==\"kill-ok\"][0]
assert x[\"response\"][0][\"status\"]==\"applied\"' '$TMP/dummy-meta.json' '$TMP/kill-out.jsonl'"
wait "$DUMMY_PID" 2>/dev/null

########################################
echo "=== 4. exporters (webhook HMAC, syslog, SIEM CEF, fail2ban) ==="
WEB_PORT=$(free_port)
UDP_PORT=$(free_port)
mkdir -p "$TMP/export-out" "$TMP/evidence-export"
python3 tests/export_server.py --webhook-port "$WEB_PORT" --udp-port "$UDP_PORT" \
  --outdir "$TMP/export-out" --secret "testsecret" --timeout 15 \
  --expected-webhook 1 --expected-udp 2 >"$TMP/export-server.result" 2>"$TMP/export-server.err" &
EXP_PID=$!; PIDS+=("$EXP_PID")
for _ in $(seq 1 30); do
  python3 -c "import socket,sys
s=socket.socket(); s.settimeout(0.2)
try: s.connect(('127.0.0.1',$WEB_PORT)); sys.exit(0)
except Exception: sys.exit(1)
finally: s.close()" && break
  sleep 0.1
done
cat > "$TMP/export-config.json" <<EOF
{
  "threshold": 70,
  "window_seconds": 10,
  "response": {"enabled": false},
  "export": {
    "evidence_dir": "$TMP/evidence-export",
    "fail2ban": {"enabled": true, "log_file": "$TMP/fail2ban.log", "jail": "hound", "use_client": false},
    "syslog": {"enabled": true, "network": "udp", "address": "127.0.0.1:$UDP_PORT", "facility": "local0"},
    "webhook": {"enabled": true, "url": "http://127.0.0.1:$WEB_PORT/hook", "timeout_seconds": 3, "retries": 1, "backoff_ms": 50, "secret": "testsecret", "headers": {"X-Test": "hound"}},
    "siem": {"enabled": true, "format": "cef", "network": "udp", "address": "127.0.0.1:$UDP_PORT", "facility": "local0"}
  }
}
EOF
TMP="$TMP" python3 - <<'PY'
import json, os
tmp = os.environ["TMP"]
a = {
  "schema":"hound.alert.v1","id":"export-alert-1","timestamp":"2026-12-24T00:00:00Z","source":"http",
  "actor":{"type":"ip","ip":"203.0.113.10","ua":"curl/8","ua_family":"curl"},
  "signals":[{"name":"probe_sweep","score":45,"details":{}},{"name":"cred_velocity","score":40,"details":{}}],
  "score":85,"threshold":70,
  "window":{"start":"2026-12-24T00:00:00Z","end":"2026-12-24T00:00:01Z","seconds":1},
  "evidence_ref":"","recommended_actions":["block"]
}
open(os.path.join(tmp, "export-alert.json"), "w").write(json.dumps(a) + "\n")
PY
./bin/hound-respond --config "$TMP/export-config.json" < "$TMP/export-alert.json" \
  >/dev/null 2>"$TMP/export-respond.log"
wait "$EXP_PID"; EXP_RC=$?
check "export receiver received webhook + 2 UDP datagrams" test "$EXP_RC" = 0
TMP="$TMP" python3 - <<'PY'
import glob, json, os, re
tmp = os.environ["TMP"]
assert open(os.path.join(tmp, "export-out", "hmac_ok")).read().strip() == "1"
webhooks = [json.loads(l) for l in open(os.path.join(tmp, "export-out", "webhook.jsonl")) if l.strip()]
assert webhooks and len(webhooks) >= 1
wh = webhooks[0]
assert wh["alert"]["id"] == "export-alert-1"
assert wh["evidence"]["alert_id"] == "export-alert-1"
assert "response" in wh["evidence"]
evref = wh["alert"]["evidence_ref"]
assert evref and os.path.isfile(evref) and (os.stat(evref).st_mode & 0o777) == 0o640
udp = open(os.path.join(tmp, "export-out", "udp.txt")).read().splitlines()
assert any(l.startswith("<") and "hound.alert.v1" in l and "export-alert-1" in l and "203.0.113.10" in l for l in udp), udp
cef = [l for l in udp if l.startswith("CEF:0|HOUND|hound|1.0|")]
assert cef, udp
assert any("src=203.0.113.10" in l and "probe_sweep" in l and evref in l for l in cef), cef
# fail2ban line matches shipped failregex
fb = open(os.path.join(tmp, "fail2ban.log")).read().strip()
assert "src=203.0.113.10" in fb and evref in fb and "export-alert-1" in fb, fb
pat = None
for line in open("examples/fail2ban/filter.d/hound.conf"):
    if line.startswith("failregex"):
        pat = line.split("=",1)[1].strip()
assert pat
pat = pat.replace("<HOST>", r"\S+")
assert re.search(pat, fb), (pat, fb)
print("export checks ok")
PY
check "webhook HMAC/evidence + syslog RFC5424 + CEF + fail2ban failregex" test $? -eq 0
check "fail2ban filter/jail examples shipped" test -f examples/fail2ban/filter.d/hound.conf -a -f examples/fail2ban/jail.local

########################################
echo "=== 5. eBPF smoke test (real load/attach, events/alerts, SIGINT exit) ==="
mkdir -p "$TMP/evidence-ebpf"
cat > "$TMP/ebpf-config.json" <<EOF
{
  "threshold": 40,
  "window_seconds": 5,
  "warmup_requests": 2,
  "export": {"evidence_dir": "$TMP/evidence-ebpf"}
}
EOF
./bin/hound-ebpf --config "$TMP/ebpf-config.json" --alert-file "$TMP/ebpf-alerts.jsonl" \
  --duration 0 >"$TMP/ebpf.out" 2>"$TMP/ebpf.log" &
EBPF_PID=$!; PIDS+=("$EBPF_PID")
EBPF_READY=0
for _ in $(seq 1 50); do
  if grep -q 'ebpf detector running' "$TMP/ebpf.log" 2>/dev/null; then EBPF_READY=1; break; fi
  if ! kill -0 "$EBPF_PID" 2>/dev/null; then break; fi
  sleep 0.1
done
check "hound-ebpf loaded and attached on this kernel" test "$EBPF_READY" = 1
check "kprobe attach log (tcp_v4_connect, tcp_v6_connect, execve)" bash -c "grep -q 'attached kprobe tcp_v4_connect' '$TMP/ebpf.log' && grep -q 'attached kprobe tcp_v6_connect' '$TMP/ebpf.log' && grep -q 'attached kprobe execve' '$TMP/ebpf.log'"
python3 tests/ebpf_attacker.py >"$TMP/ebpf-attacker.log" 2>&1
sleep 1.0
kill -INT "$EBPF_PID" 2>/dev/null
wait "$EBPF_PID"; EBPF_RC=$?
check "hound-ebpf exits cleanly (0) on SIGINT" test "$EBPF_RC" = 0
check "hound-ebpf detach log" bash -c "grep -q 'shutting down; detaching' '$TMP/ebpf.log'"
check "no leftover hound kprobe events after exit" bash -c "! grep -q ':hound/' /sys/kernel/tracing/kprobe_events 2>/dev/null"
TMP="$TMP" python3 - <<'PY'
import json, os
tmp = os.environ["TMP"]
lines = [l for l in open(os.path.join(tmp, "ebpf-alerts.jsonl")) if l.strip()]
assert lines, "no ebpf alerts emitted"
alerts = [json.loads(l) for l in lines]
names = set()
for a in alerts:
    assert a["schema"] == "hound.alert.v1" and a["source"] == "ebpf"
    assert a["actor"]["type"] == "pid" and a["actor"]["pid"] > 1
    assert a["actor"].get("starttime", 0) > 0
    assert "kill_process" in a["recommended_actions"]
    assert os.path.isfile(a["evidence_ref"])
    ev = json.load(open(a["evidence_ref"]))
    assert ev["schema"] == "hound.evidence.v1"
    assert ev["ebpf"]["pid"] == a["actor"]["pid"]
    assert len(ev["ebpf"]["events"]) > 0
    for s in a["signals"]:
        names.add(s["name"])
assert {"probe_sweep", "error_learning", "cred_velocity"} & names
print("ebpf checks ok", names)
PY
check "eBPF alert JSON + evidence events + signal vocabulary" test $? -eq 0

########################################
echo "=== 6. cleanup ==="
cleanup_iptables
check "HOUND-INPUT chain removed after cleanup" bash -c "! iptables -w -t filter -L HOUND-INPUT -n >/dev/null 2>&1 && ! iptables -w -t nat -L HOUND-INPUT -n >/dev/null 2>&1"
for pid in "${PIDS[@]:-}"; do [ -n "$pid" ] && kill "$pid" 2>/dev/null; done
sleep 0.1
check "no leftover hound test processes" bash -c "! pgrep -f 'bin/hound-(http|respond|ebpf).*hound-selftest' >/dev/null 2>&1"

echo "SUMMARY: PASS=$PASS FAIL=$FAIL"
if [ "$FAIL" -eq 0 ]; then
  echo "ALL SELFTEST CHECKS PASSED"
  exit 0
else
  echo "SELFTEST FAILURES: $FAIL"
  exit 1
fi
