#!/usr/bin/env python3
"""Benign browser-like traffic generator (must not trigger alerts)."""
import argparse
import http.client
import time

UA = "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="127.0.0.1:18080")
    args = ap.parse_args()
    host, port = args.proxy.rsplit(":", 1)
    port = int(port)
    paths = ["/", "/about", "/docs", "/pricing", "/contact", "/blog", "/faq", "/terms", "/privacy", "/status"]
    for p in paths:
        conn = http.client.HTTPConnection(host, port, timeout=5)
        try:
            conn.request("GET", p, headers={"User-Agent": UA})
            r = conn.getresponse()
            r.read()
        except Exception:
            pass
        finally:
            conn.close()
        time.sleep(0.05)


if __name__ == "__main__":
    main()
