#!/usr/bin/env python3
"""Local mock webhook HTTP + UDP syslog/SIEM receiver for HOUND selftest."""
import argparse
import hashlib
import hmac
import http.server
import json
import os
import socket
import threading
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--webhook-port", type=int, required=True)
    ap.add_argument("--udp-port", type=int, required=True)
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--secret", default="")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--expected-webhook", type=int, default=1)
    ap.add_argument("--expected-udp", type=int, default=2)
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)

    state = {"webhooks": [], "udp": [], "hmac_ok": False}
    lock = threading.Lock()
    done = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(n)
            sig = self.headers.get("X-Hound-Signature", "")
            ok = True
            if args.secret:
                want = "sha256=" + hmac.new(args.secret.encode(), body, hashlib.sha256).hexdigest()
                ok = hmac.compare_digest(sig, want)
            with lock:
                state["webhooks"].append(body.decode(errors="replace"))
                state["hmac_ok"] = ok
                if len(state["webhooks"]) >= args.expected_webhook:
                    done.set()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", args.webhook_port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.bind(("127.0.0.1", args.udp_port))
    us.settimeout(0.2)

    start = time.time()
    while not done.is_set() and time.time() - start < args.timeout:
        try:
            data, _ = us.recvfrom(65535)
            with lock:
                state["udp"].append(data.decode(errors="replace"))
                if len(state["udp"]) >= args.expected_udp and len(state["webhooks"]) >= args.expected_webhook:
                    done.set()
        except socket.timeout:
            pass
    # Drain any remaining UDP packets briefly.
    us.settimeout(0.1)
    for _ in range(5):
        try:
            data, _ = us.recvfrom(65535)
            with lock:
                state["udp"].append(data.decode(errors="replace"))
        except socket.timeout:
            break
    srv.shutdown()
    us.close()

    with open(os.path.join(args.outdir, "webhook.jsonl"), "w") as f:
        for w in state["webhooks"]:
            f.write(w + "\n")
    with open(os.path.join(args.outdir, "udp.txt"), "w") as f:
        for u in state["udp"]:
            f.write(u + "\n")
    with open(os.path.join(args.outdir, "hmac_ok"), "w") as f:
        f.write("1" if state["hmac_ok"] else "0")
    if len(state["webhooks"]) < args.expected_webhook or len(state["udp"]) < args.expected_udp or not state["hmac_ok"]:
        print(json.dumps({"ok": False, "webhooks": len(state["webhooks"]), "udp": len(state["udp"]), "hmac_ok": state["hmac_ok"]}))
        raise SystemExit(1)
    print(json.dumps({"ok": True, "webhooks": len(state["webhooks"]), "udp": len(state["udp"]), "hmac_ok": state["hmac_ok"]}))


if __name__ == "__main__":
    main()
