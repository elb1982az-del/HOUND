#!/usr/bin/env python3
"""Dummy HTTP upstream for hound-http proxy selftest."""
import argparse
import http.server
import urllib.parse


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _handle(self):
        u = urllib.parse.urlparse(self.path)
        path = u.path
        if path.startswith("/item/"):
            status = 404
        elif path.startswith("/api/search"):
            q = urllib.parse.parse_qs(u.query)
            status = 200 if "sort" in q or "limit" in q else 404
        elif path.startswith("/login"):
            status = 401
        else:
            status = 200
        body = b"ok\n"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _handle
    do_POST = _handle


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18081)
    args = ap.parse_args()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
