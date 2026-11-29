#!/bin/bash
# Mycelium — end-to-end smoke test against a running stack.
# Creates a throwaway tenant, scans one seed, waits for completion and
# checks the scan's counters and graph. Exits non-zero on any failure.
# Usage: MYCELIUM_ADMIN_KEY=<key> bash scripts/smoke.sh <seed> [seed_type]
#   MYCELIUM_API_PORT  API port on 127.0.0.1 (default 8080)
#   SMOKE_TIMEOUT      seconds to wait for completion (default 120)
#   SMOKE_MIN_NODES    minimum node_count (default 2)
#   SMOKE_SCOPE_CIDRS  comma-separated CIDRs set as the tenant's scope
#   SMOKE_VULN_SCAN    vuln_scan profile (detect or kev); needs a scope
#   SMOKE_EXPECT_FINDING  template ID a Finding must carry, FOUND_IN a URL;
#                      without SMOKE_VULN_SCAN the graph must hold no Finding
#   SMOKE_PORT_SCAN    1 sets port_scan; needs a scope
#   SMOKE_EXPECT_PORT  TCP port nmap must record on the seed's address (a
#                      Network seed's prefix is stripped); without
#                      SMOKE_PORT_SCAN no Service may carry nmap_ properties
set -euo pipefail

seed=${1:?usage: smoke.sh <seed> [seed_type]}
seed_type=${2:-Domain}
api="http://127.0.0.1:${MYCELIUM_API_PORT:-8080}"
timeout=${SMOKE_TIMEOUT:-120}
min_nodes=${SMOKE_MIN_NODES:-2}
scope_cidrs=${SMOKE_SCOPE_CIDRS:-}
vuln_scan=${SMOKE_VULN_SCAN:-}
expect_finding=${SMOKE_EXPECT_FINDING:-}
port_scan=${SMOKE_PORT_SCAN:-}
expect_port=${SMOKE_EXPECT_PORT:-}
admin=${MYCELIUM_ADMIN_KEY:?set MYCELIUM_ADMIN_KEY to config.yaml api.admin_key}

fail() { echo "smoke: FAIL: $*" >&2; exit 1; }

curl -sf -m 5 "$api/api/health" >/dev/null || fail "API not healthy at $api"

tenant=$(curl -sf -m 10 -X POST "$api/api/tenants" \
  -H "Authorization: Bearer $admin" -H 'Content-Type: application/json' \
  -d "{\"name\":\"smoke-$(date +%s)\",\"plan\":\"free\"}") \
  || fail "create tenant (wrong admin key?)"
key=$(jq -er .api_key <<<"$tenant") || fail "tenant response has no api_key"
auth=(-H "Authorization: Bearer $key")

if [ -n "$scope_cidrs" ]; then
  scope=$(jq -nc --arg id "$(jq -r .tenant.id <<<"$tenant")" --arg c "$scope_cidrs" \
    '{tenant_id:$id, domains:[], cidrs:($c | split(","))}')
  curl -sf -m 10 -X POST "$api/api/tenants/scope" -H "Authorization: Bearer $admin" \
    -H 'Content-Type: application/json' -d "$scope" >/dev/null || fail "set scope $scope_cidrs"
fi

body=$(jq -nc --arg s "$seed" --arg t "$seed_type" --arg v "$vuln_scan" --arg p "$port_scan" \
  '{seed:$s, seed_type:$t} + (if $v == "" then {} else {vuln_scan:$v} end)
   + (if $p == "1" then {port_scan:true} else {} end)')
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

findings=$(jq '[.nodes[] | select(.label == "Finding")] | length' <<<"$graph")
if [ -z "$vuln_scan" ]; then
  [ "$findings" -eq 0 ] || fail "scan without vuln_scan produced $findings Finding nodes"
elif [ -n "$expect_finding" ]; then
  jq -e --arg tid "$expect_finding" '
    [.nodes[] | select(.label == "Finding" and .properties.template_id == $tid) | .id] as $f
    | [.edges[] | select(.type == "FOUND_IN" and (.source as $s | $f | index($s)))] | length > 0' \
    <<<"$graph" >/dev/null || fail "no Finding for $expect_finding FOUND_IN a URL"
fi

nmapped=$(jq '[.nodes[] | select(.label == "Service" and .properties.nmap_name != null)] | length' <<<"$graph")
if [ "$port_scan" != 1 ]; then
  [ "$nmapped" -eq 0 ] || fail "scan without port_scan has $nmapped nmap Services"
elif [ -n "$expect_port" ]; then
  host=${seed%/*}
  jq -e --arg v "$host:$expect_port/tcp" '
    [.nodes[] | select(.label == "Service" and .properties.value == $v and .properties.nmap_name != null)]
    | length == 1' <<<"$graph" >/dev/null || fail "nmap did not record $host:$expect_port/tcp"
fi

corr=$(curl -sf -m 30 "$api/api/scans/$id/correlations" "${auth[@]}") || fail "read correlations"
jq -e '.correlations | type == "array"' <<<"$corr" >/dev/null || fail "correlations is not a list"

echo "smoke: ok scan=$id status=$status nodes=$nodes edges=$edges jobs=$done_/$dispatched"
echo "smoke: correlations $(jq -c '[.correlations[].rule] | group_by(.) | map({(.[0]): length}) | add // {}' <<<"$corr")"
echo "smoke: labels $(jq -c '[.nodes[].label] | group_by(.) | map({(.[0]): length}) | add' <<<"$graph")"
