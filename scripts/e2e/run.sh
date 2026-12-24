#!/usr/bin/env bash
# End-to-end tests against a disposable Stalwart in Docker (publishes 127.0.0.1:443) and a
# disposable PostgreSQL for the OAuth bridge (127.0.0.1:55432). The static server uses SQLite.
# Usage: scripts/e2e/run.sh   (from the repository root)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
cleanup() {
  status=$?
  if [ $status -ne 0 ]; then
    for f in "$work"/*.log; do [ -f "$f" ] && { echo "--- $f"; tail -20 "$f"; }; done
  fi
  kill $(jobs -p) 2>/dev/null || true
  docker rm -f jmap-rmcp-test jmap-rmcp-pg >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
pg_image=${PG_IMAGE:-mirror.gcr.io/library/postgres:17-alpine}
docker rm -f jmap-rmcp-pg >/dev/null 2>&1 || true
docker run -d --name jmap-rmcp-pg -e POSTGRES_USER=mcp -e POSTGRES_PASSWORD=mcppw -e POSTGRES_DB=mcp \
  -p 127.0.0.1:55432:5432 "$pg_image" >/dev/null

# These are upstream's tests, of tools this fork leaves out: see src/tools/policy.rs.
cargo build --features upstream-tests --manifest-path "$root/Cargo.toml"
bin="$root/target/debug/jmap-rmcp"
(cd "$work" && python3 "$here/stalwart.py" > stalwart.json)
pw=$(python3 -c "import json;print(json.load(open('$work/stalwart.json'))['password'])")
dev=(--allow-private-networks --dev-insecure-tls --dev-resolve "mail.example.test=127.0.0.1,example.test=127.0.0.1" --enable-send)

JMAP_MCP_DATA_DIR="$work/static" "$bin" serve --listen 127.0.0.1:8090 "${dev[@]}" \
  --jmap-server alice@example.test --jmap-username alice@example.test --jmap-password "$pw" \
  --files-url https://mail.example.test/dav/file --api-token test-token-0123456789abcdef > "$work/static.log" 2>&1 &
for _ in $(seq 60); do docker exec jmap-rmcp-pg pg_isready -U mcp -d mcp -h 127.0.0.1 >/dev/null 2>&1 && break; sleep 0.5; done
export JMAP_MCP_DATABASE_URL="postgres://mcp:mcppw@127.0.0.1:55432/mcp?sslmode=disable"
key=$(openssl rand -base64 32)
# Two bridge instances sharing the database and the key, as behind a load balancer.
for p in 8091 8092; do
  JMAP_MCP_MASTER_KEY="$key" JMAP_MCP_DATA_DIR="$work/oauth$p" "$bin" serve --listen 127.0.0.1:$p \
    --public-url http://127.0.0.1:8091 "${dev[@]}" > "$work/oauth$p.log" 2>&1 &
done
for p in 8090 8091 8092; do
  for _ in $(seq 50); do curl -sf --noproxy '*' "http://127.0.0.1:$p/healthz" >/dev/null && break; sleep 0.2; done
done
# An instance with another master key must refuse the database.
if JMAP_MCP_MASTER_KEY=$(openssl rand -base64 32) "$bin" serve --listen 127.0.0.1:8093 > "$work/wrongkey.log" 2>&1; then
  echo "an instance with another master key started"; exit 1
fi
grep -q "master key is not the one" "$work/wrongkey.log"
unset JMAP_MCP_DATABASE_URL
# agent_test.py starts its own bridges, in a schema of their own.
docker exec jmap-rmcp-pg psql -q -U mcp -d mcp -c 'CREATE SCHEMA agents'

cd "$work"
cp "$here/mcp.py" "$here/jm.py" "$here/fakes.py" .
python3 "$here/tools_test.py"
python3 "$here/mrtr_test.py"
python3 "$here/oauth_test.py"
python3 "$here/calendar_test.py"
python3 "$here/changes_test.py"
python3 "$here/filters_test.py"
python3 "$here/drive_test.py"
python3 "$here/pdf_test.py"
python3 "$here/sharing_test.py"
python3 "$here/shared_drive_test.py"  # after sharing_test, which starts with nothing shared
BIN="$bin" python3 "$here/agent_test.py"
python3 "$here/push_test.py"  # last: it restarts Stalwart
echo "e2e: done"
