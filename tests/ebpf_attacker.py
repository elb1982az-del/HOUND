#!/usr/bin/env python3
"""Rapid connect + child process generator for HOUND eBPF smoke test."""
import socket
import subprocess
import time


def main():
    # Spawn a child to exercise the execve event path.
    subprocess.Popen(["/bin/true"]).wait()
    for port in range(48100, 48140):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.05)
        try:
            s.connect(("127.0.0.1", port))
        except Exception:
            pass
        s.close()
    # Post-exec connect burst from a child process.
    code = (
        "import socket\n"
        "for p in range(48200,48230):\n"
        " s=socket.socket(); s.settimeout(0.02)\n"
        " try: s.connect(('127.0.0.1',p))\n"
        " except Exception: pass\n"
        " s.close()\n"
    )
    subprocess.Popen(["python3", "-c", code]).wait()


if __name__ == "__main__":
    main()
