#!/usr/bin/env python3
"""Generate a synthetic access log for HOUND replay/response tests.
Addresses are placeholders/TEST-NET only (default 198.51.100.7).
Never writes raw secrets: passwords are synthetic placeholders and only query
key names are needed for detection.
"""
import argparse
import datetime
import json
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", default="198.51.100.7")
    ap.add_argument("--out", default="-")
    ap.add_argument("--format", choices=["combined", "json", "plain"], default="combined")
    ap.add_argument("--pattern", choices=["all", "probe", "cred"], default="all")
    ap.add_argument("--count", type=int, default=1)
    args = ap.parse_args()

    base = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    days = ["02/Jan/2006:15:04:05 -0700"]
    events = []

    for _ in range(args.count):
        if args.pattern in ("all", "probe"):
            for i in range(1, 13):
                events.append((base + datetime.timedelta(milliseconds=20 * len(events)),
                               "GET", f"/item/{i}", 404, "", "", "python-requests/2.31"))
            for key, status in (("q", 404), ("id", 404), ("user", 401), ("filter", 403), ("sort", 200)):
                events.append((base + datetime.timedelta(milliseconds=20 * len(events)),
                               "GET", f"/api/search?{key}=x", status, "", "", "python-requests/2.31"))
        if args.pattern in ("all", "cred"):
            for i in range(6):
                u = f"user{i}"
                p = f"pass{i}0"
                events.append((base + datetime.timedelta(milliseconds=20 * len(events)),
                               "POST", f"/login?username={u}&password={p}", 401, u, p, "python-requests/2.31"))

    out = sys.stdout if args.out == "-" else open(args.out, "w")
    try:
        for ev in events:
            ts = ev[0]
            if args.format == "json":
                rec = {
                    "timestamp": ts.isoformat().replace("+00:00", "Z"),
                    "ip": args.ip,
                    "method": ev[1],
                    "path": ev[2],
                    "status": ev[3],
                    "user_agent": ev[6],
                }
                out.write(json.dumps(rec) + "\n")
            elif args.format == "plain":
                out.write(f"{args.ip} {ev[1]} {ev[2]} {ev[3]} {ev[6]}\n")
            else:
                cts = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
                out.write(f'{args.ip} - - [{cts}] "{ev[1]} {ev[2]} HTTP/1.1" {ev[3]} 123 "-" "{ev[6]}"\n')
    finally:
        if out is not sys.stdout:
            out.close()


if __name__ == "__main__":
    main()
