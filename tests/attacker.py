#!/usr/bin/env python3
"""Synthetic agentic attacker generator for HOUND proxy selftest.
Uses placeholder/TEST-NET addresses only. Sends traffic through hound-http proxy.
"""
import argparse
import http.client
import sys
import time

UA = "python-requests/2.31.0"


def request(host, port, method, path, ua=UA):
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.request(method, path, headers={"User-Agent": ua, "Accept": "*/*"})
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="127.0.0.1:18080", help="host:port of hound-http proxy")
    ap.add_argument("--ua", default=UA)
    ap.add_argument("--rounds", type=int, default=2)
    args = ap.parse_args()
    host, port = args.proxy.rsplit(":", 1)
    port = int(port)

    # 1) probe_sweep: sequential numeric paths returning 404
    for r in range(args.rounds):
        for i in range(1, 9):
            try:
                request(host, port, "GET", f"/item/{i}", args.ua)
            except Exception as e:
                print("request error:", e, file=sys.stderr)
        # 2) error_learning: error run then success-shaped retry, parameter guessing
        for key in ("q", "id", "user", "filter"):
            try:
                request(host, port, "GET", f"/api/search?{key}=test", args.ua)
            except Exception as e:
                print("request error:", e, file=sys.stderr)
        try:
            request(host, port, "GET", "/api/search?sort=asc&limit=10", args.ua)
        except Exception as e:
            print("request error:", e, file=sys.stderr)
        # 3) cred_velocity: fast login attempts with high credential cardinality
        for i in range(1, 7):
            try:
                request(host, port, "POST", f"/login?username=user{i}&password=pass{i}0", args.ua)
            except Exception as e:
                print("request error:", e, file=sys.stderr)
        if r + 1 < args.rounds:
            time.sleep(0.15)


if __name__ == "__main__":
    main()
