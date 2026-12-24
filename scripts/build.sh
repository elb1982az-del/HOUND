#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p bin

echo "[build] eBPF object + hound-ebpf"
make -C ebpf

echo "[build] Go native (arm64) binaries"
(
  cd http
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o ../bin/hound-http ./cmd/hound-http
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o ../bin/hound-respond ./cmd/hound-respond
)

echo "[build] Go amd64 cross-compiled binaries"
(
  cd http
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ../bin/hound-http-amd64 ./cmd/hound-http
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ../bin/hound-respond-amd64 ./cmd/hound-respond
)

echo "[build] built binaries:"
for f in bin/hound-http bin/hound-respond bin/hound-http-amd64 bin/hound-respond-amd64 bin/hound-ebpf bin/hound.bpf.o; do
  printf '  %s\n' "$ROOT/$f"
done

echo "[test] Go unit tests"
(cd http && go test ./...)

echo "[test] selftest"
bash "$ROOT/scripts/selftest.sh"
