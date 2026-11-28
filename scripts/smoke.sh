#!/bin/bash
# Mycelium — end-to-end smoke test against a running stack.
# Creates a throwaway tenant, scans one seed, waits for completion and
# checks the scan's counters and graph. Exits non-zero on any failure.
# Usage: MYCELIUM_ADMIN_KEY=<key> bash scripts/smoke.sh <seed> [seed_type]
#   MYCELIUM_API_PORT  API port on 127.0.0.1 (default 8080)
#   SMOKE_TIMEOUT      seconds to wait for completion (default 120)
#   SMOKE_MIN_NODES    minimum node_count (default 2)
set -euo pipefail

seed=${1:?usage: smoke.sh <seed> [seed_type]}
seed_type=${2:-Domain}
api="http://127.0.0.1:${MYCELIUM_API_PORT:-8080}"
timeout=${SMOKE_TIMEOUT:-120}
min_nodes=${SMOKE_MIN_NODES:-2}
admin=${MYCELIUM_ADMIN_KEY:?set MYCELIUM_ADMIN_KEY to config.yaml api.admin_key}

fail() { echo "smoke: FAIL: $*" >&2; exit 1; }

curl -sf -m 5 "$api/api/health" >/dev/null || fail "API not healthy at $api"

key=$(curl -sf -m 10 -X POST "$api/api/tenants" \
  -H "Authorization: Bearer $admin" -H 'Content-Type: application/json' \
  -d "{\"name\":\"smoke-$(date +%s)\",\"plan\":\"free\"}" | jq -er .api_key) \
  || fail "create tenant (wrong admin key?)"
auth=(-H "Authorization: Bearer $key")

body=$(jq -nc --arg s "$seed" --arg t "$seed_type" '{seed:$s, seed_type:$t}')
id=$(curl -sf -m 10 -X POST "$api/api/scans" "${auth[@]}" \
  -H 'Content-Type: application/json' -d "$body" | jq -er .id) \
  || fail "start scan of $seed_type $seed"

deadline=$((SECONDS + timeout))
while :; do
  scan=$(curl -sf -m 10 "$api/api/scans/$id" "${auth[@]}") || fail "read scan $id"
  status=$(jq -r .status <<<"$scan")
  [ "$status" != running ] && break
  [ $SECONDS -ge $deadline ] && fail "scan $id still running after ${timeout}s: $scan"
  sleep 2
done

[ "$status" = completed ] || fail "scan $id ended $status: $scan"
dispatched=$(jq -r .jobs_dispatched <<<"$scan")
done_=$(jq -r .jobs_done <<<"$scan")
nodes=$(jq -r .node_count <<<"$scan")
[ "$dispatched" -gt 0 ] && [ "$dispatched" -eq "$done_" ] \
  || fail "jobs dispatched $dispatched, done $done_"
[ "$nodes" -ge "$min_nodes" ] || fail "node_count $nodes < $min_nodes"

graph=$(curl -sf -m 10 "$api/api/scans/$id/graph" "${auth[@]}") || fail "read graph"
jq -e --arg s "$seed" '[.nodes[] | select(.properties.value == $s)] | length == 1' <<<"$graph" >/dev/null \
  || fail "seed $seed missing from the scan graph"
edges=$(jq '.edges | length' <<<"$graph")
[ "$edges" -gt 0 ] || fail "scan graph has no edges"

echo "smoke: ok scan=$id status=$status nodes=$nodes edges=$edges jobs=$done_/$dispatched"
echo "smoke: labels $(jq -c '[.nodes[].label] | group_by(.) | map({(.[0]): length}) | add' <<<"$graph")"
