#!/usr/bin/env bash
# Start the isolated lab, test each path against the intended policy, then tear it down.
set -euo pipefail
cd "$(dirname "$0")"
compose() { docker compose -f compose.yaml "$@"; }
trap 'compose down --remove-orphans >/dev/null 2>&1 || true' EXIT

compose up -d >/dev/null 2>&1
sleep 2

failures=0
check() { # from target port expected description
  local from=$1 target=$2 port=$3 expected=$4 what=$5 out tcp
  out=$(compose exec -T "$from" python3 /lab/probe.py "$target" "$port")
  tcp=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tcp"])')
  if [[ $tcp == "$expected" || ( $expected == blocked && $tcp != connected ) ]]; then
    printf 'PASS  %-10s -> %-22s %-10s (%s)  %s\n' "$from" "$target:$port" "$tcp" "$expected" "$what"
  else
    printf 'FAIL  %-10s -> %-22s %-10s (expected %s)  %s\n' "$from" "$target:$port" "$tcp" "$expected" "$what"
    failures=$((failures + 1))
  fi
}

check bastion   app-server   8080 connected "jump host reaches the server VLAN"
check admin-pc  bastion      2222 connected "admin network reaches the bastion's admin listener"
check staff-pc  172.31.99.5  2222 blocked   "staff VLAN cannot reach the bastion"
check admin-pc  172.31.20.10 8080 blocked   "admin PC cannot bypass the bastion by IP"
check staff-pc  app-server   8080 blocked   "staff VLAN cannot resolve server names"
check staff-pc  172.31.20.10 8080 blocked   "staff VLAN cannot reach the server by IP"
check app-server 203.0.113.10 443 blocked   "no egress beyond the lab (documentation address, never routed)"

echo "$failures unexpected result(s)"
exit "$failures"
