#!/usr/bin/env bash
# W0-04 real-isolation runner (DEV ONLY, synthetic data only).
#
# Runs the `linux_isolation` Go tests inside a privileged Debian container on
# the local Docker daemon (on macOS: Docker Desktop's linuxkit VM). This is
# NESTED DEV-VM EVIDENCE, not PA-23 production target-host evidence.
#
# Steps: fetch + verify the pinned gVisor release (sha512 pinned below AND
# matched against the release's published .sha512), build the runner image,
# cross-compile the test binary, pa-supervisor and sbxprobe for the daemon's
# Linux arch, start a throwaway PostgreSQL on a private Docker network, run
# the tests, remove every container/network it created.
#
# Env: PA_RUNSC_CACHE (download cache dir), PA_ISO_JSON (write go test JSON
# here), PA_ISO_RUN (test -run filter), PA_TEST_PG_IMAGE (override image).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GVISOR_RELEASE="20261123.2"
# Pinned 2026-11-29 from storage.googleapis.com/gvisor/releases/release/20261123.2/<arch>/gvisor.tar.bz2.sha512
pinned_sha512() {
  case "$1" in
    aarch64) echo "d2dc0e7456f80d47e52fdc6f84b820fb50f3c44c137e9e48b37ed692680b6dddc3335e8cbf65b5bc5851aa75e9da410b7b1cd21a5be402714456a23d070bd757" ;;
    *) echo "" ;; # x86_64 not pinned yet (no amd64 run recorded)
  esac
}
PG_IMAGE="${PA_TEST_PG_IMAGE:-pgvector/pgvector:0.8.7-pg18-trixie@sha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa}"
RUNNER_IMAGE="pa-w04-isolation:dev"

ARCH="$(docker info --format '{{.Architecture}}')"
case "$ARCH" in
  aarch64|arm64) ARCH=aarch64; GOARCH=arm64 ;;
  x86_64|amd64) ARCH=x86_64; GOARCH=amd64 ;;
  *) echo "unsupported docker arch $ARCH" >&2; exit 2 ;;
esac
WANT_SHA="$(pinned_sha512 "$ARCH")"
if [[ -z "$WANT_SHA" ]]; then
  echo "BLOCKED: no pinned gVisor sha512 for $ARCH; pin it from the release before running" >&2
  exit 3
fi

CACHE="${PA_RUNSC_CACHE:-$HOME/.cache/pa-runsc/$GVISOR_RELEASE/$ARCH}"
mkdir -p "$CACHE"
TAR="$CACHE/gvisor.tar.bz2"
URL="https://storage.googleapis.com/gvisor/releases/release/$GVISOR_RELEASE/$ARCH/gvisor.tar.bz2"
if [[ ! -f "$TAR" ]]; then
  curl -fsSL -o "$TAR.part" "$URL"
  mv "$TAR.part" "$TAR"
fi
PUBLISHED="$(curl -fsSL "$URL.sha512" | awk '{print $1}')"
GOT="$(shasum -a 512 "$TAR" | awk '{print $1}')"
if [[ "$GOT" != "$WANT_SHA" || "$PUBLISHED" != "$WANT_SHA" ]]; then
  echo "gVisor checksum mismatch: got=$GOT published=$PUBLISHED pinned=$WANT_SHA" >&2
  exit 4
fi
GV="$CACHE/x"
if [[ ! -x "$GV/runsc" ]]; then
  rm -rf "$GV"; mkdir -p "$GV"
  tar -xjf "$TAR" -C "$GV"
fi
echo "gVisor $GVISOR_RELEASE $ARCH sha512 verified (pinned and published match)"

docker build -q -t "$RUNNER_IMAGE" "$ROOT/test/isolation" >/dev/null
OUT="$(mktemp -d)"
NAME="pa-iso-$(openssl rand -hex 4)"
NET="$NAME-net"
PG="$NAME-pg"
cleanup() {
  docker rm -f "$NAME-runner" "$PG" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$OUT"
}
trap cleanup EXIT

( cd "$ROOT"
  GOOS=linux GOARCH="$GOARCH" CGO_ENABLED=0 go test -c -tags linux_isolation -o "$OUT/isolation.test" ./test/isolation
  GOOS=linux GOARCH="$GOARCH" CGO_ENABLED=0 go build -o "$OUT/pa-supervisor" ./cmd/pa-supervisor
  GOOS=linux GOARCH="$GOARCH" CGO_ENABLED=0 go build -tags linux_isolation -o "$OUT/sbxprobe" ./test/isolation/sbxprobe )

PW="$(openssl rand -hex 16)"
docker network create --internal "$NET" >/dev/null
docker run -d --rm --name "$PG" --network "$NET" -e POSTGRES_PASSWORD="$PW" -e POSTGRES_USER=postgres "$PG_IMAGE" >/dev/null
echo "runner image: $(docker image inspect "$RUNNER_IMAGE" --format '{{.Id}}'); pg image: $PG_IMAGE"

RUN_FILTER="${PA_ISO_RUN:-.}"
set +e
docker run --rm --name "$NAME-runner" --privileged --network "$NET" \
  -v "$OUT:/opt/pa:ro" -v "$GV:/opt/gvisor:ro" \
  -e PA_ISO_RUNSC=/opt/gvisor/runsc -e PA_ISO_BIN=/opt/pa \
  -e PA_ISO_DB_ADMIN_URL="postgres://postgres:$PW@$PG:5432/postgres?sslmode=disable" \
  "$RUNNER_IMAGE" /opt/pa/isolation.test -test.v=test2json -test.count=1 -test.timeout=25m -test.run "$RUN_FILTER" \
  > "$OUT/isolation.out" 2>&1
STATUS=$?
set -e
if [[ -n "${PA_ISO_JSON:-}" ]]; then
  go tool test2json -t -p github.com/dipjyotimetia/personal-agent-os/test/isolation < "$OUT/isolation.out" > "$PA_ISO_JSON"
fi
go tool test2json -p isolation < "$OUT/isolation.out" | python3 -c '
import json, sys
for line in sys.stdin:
    try: e = json.loads(line)
    except ValueError: continue
    if e.get("Action") == "output": sys.stdout.write(e.get("Output", ""))
' | grep -E "^(=== RUN|--- (PASS|FAIL|SKIP)|PASS|FAIL|ok|MEASURE|    |isolation harness)" || true
echo "isolation tests exit status: $STATUS"
exit "$STATUS"
