#!/usr/bin/env bash
# TV2 regression. All bind addresses, rules and test traffic stay inside fresh netns.
set -euo pipefail
unset PYTHONOPTIMIZE
cd "$(dirname "$0")/.."
if [[ $# -eq 0 ]]; then
  exec unshare -Urn bash integration/check_lan_isolated.sh "$(readlink /proc/self/ns/net)"
fi
[[ "$1" != "$(readlink /proc/self/ns/net)" && "$(ip -o link show | wc -l)" == 1 ]]
[[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]
dir="${GODVIEW_ROOT:-$PWD}"
python="${PYTHON:-python3}"
"$python" -c 'import pcapy'
test -f "$dir/god-view/backend/dist/god-view/backend/src/server.js"
test -f target-app/server/dist/main.js
test -f attacker/dist/demo.js
work=$(mktemp -d)
function cleanup_lab {
  local outcome=$?
  jobs -pr | xargs -r kill 2>/dev/null || true
  wait || true
  if [[ "$outcome" != 0 ]]; then
    echo "Kiểm tra lỗi trong $work" >&2
  else
    rm -rf -- "$work"
  fi
}
trap cleanup_lab EXIT
ip link set lo up
ip link add br0 type bridge
ip link set br0 up
ip addr add 192.168.88.30/24 dev br0
for i in 1 2; do
  unshare -n sleep 180 &
  pid=$!
  sleep .1
  ip link add "v$i" type veth peer name lab0 netns "$pid"
  ip link set "v$i" master br0 up
  nsenter -t "$pid" -n ip addr add 192.168.88.${i}0/24 dev lab0
  nsenter -t "$pid" -n ip link set lo up
  nsenter -t "$pid" -n ip link set lab0 up
  if [ "$i" = 1 ]; then tpid=$pid; else apid=$pid; fi
done
t=192.168.88.10 a=192.168.88.20 m=192.168.88.30
target=(nsenter -t "$tpid" -n)
peer=(nsenter -t "$apid" -n)
agent=(--target-ip "$t" --peer-ip "$a" --godview-ip "$m")
monitor="http://$m:4000"
export NO_PROXY='*' no_proxy='*'
function getjson { curl -sf --max-time 5 "$@"; }
function post { getjson -H "Content-Type: application/json" -d "$2" "$1"; }
function wait_ready {
  for _ in {1..60}; do
    if getjson "$1" >/dev/null; then return 0; fi
    sleep .2
  done
  echo "Dịch vụ chưa sẵn sàng tại $1" >&2
  return 1
}
env HOST="$m" MONITOR_IP="$m" PORT=4000 TARGET_IP="$t" ATTACKER_IP="$a" CLIENT_IP="$m" \
  TARGET_APP_URL="http://$t:18000" TARGET_AGENT_URL="http://$t:18080" ATTACKER_URL="http://$a:19090" \
  LAN_CONFIG_PATH=none LAB_DEPLOYMENT_MODE=lan-3-machines \
  bash -ec 'cd "$1/god-view/backend"; exec node dist/god-view/backend/src/server.js' bash "$dir" >"$work/hub.log" 2>&1 &
"${target[@]}" env HOST="$t" PORT=18000 TARGET_LAN_IP="$t" DATABASE_PATH="$work/target.sqlite" \
  PUBLIC_FILES_DIR="$work/public" GODVIEW_TELEMETRY_URL="$monitor/api/telemetry" JWT_SECRET="$(openssl rand -hex 32)" \
  bash -ec 'cd target-app/server; exec node dist/main.js' >"$work/target.log" 2>&1 &
target_pid=$!
"${peer[@]}" env DEMO_IP="$a" GODVIEW_IP="$m" node attacker/dist/demo.js >"$work/demo.log" 2>&1 &
wait_ready "$monitor/api/lan/config"
wait_ready "http://$t:18000/api/system/health"
wait_ready "http://$a:19090/health"
if ! getjson "$monitor/api/telemetry/packets" >/dev/null; then
  echo "Cần bản God-View có F2–F4 của TV1" >&2
  exit 1
fi
"${target[@]}" iptables -A INPUT -p tcp --dport 65530 -j DROP
"${target[@]}" "$python" integration/lan_agent.py --godview-ip "$m" >"$work/host.log" 2>&1 &
mac=$(ip -j link show br0 | "$python" -c 'import sys,json;print(json.load(sys.stdin)[0]["address"])')
"${target[@]}" "$python" integration/lan_defense.py "${agent[@]}" --syn-filter --monitor-mac "$mac" >"$work/defense.log" 2>&1 &
"${target[@]}" "$python" integration/lan_packets.py "${agent[@]}" >"$work/packets.log" 2>&1 &
wait_ready "http://$t:18080/health"
for _ in {1..50}; do
  if grep -q 'chỉ metadata' "$work/packets.log" && grep -q 'HTTP 200' "$work/host.log"; then break; fi
  sleep .1
done
grep -q 'chỉ metadata' "$work/packets.log"
getjson "http://$t:18080/health" | "$python" -c '
import json, sys
state = json.load(sys.stdin)
assert state["syn_filter"] and state["managed_arp"] and not state["blocked"]'
"${target[@]}" "$python" integration/lan_agent.py --godview-ip "$m" --check
# Assert both the Monitor acknowledgement and independently observed kernel state.
function toggle_shield {
  post "$monitor/api/defense/toggle" "{\"layer\":\"$1\",\"enabled\":$2}" |
    "$python" -c 'import json,sys
d=json.load(sys.stdin)
assert d.get("agent_synced") is True and d["layer"] == sys.argv[1], d' "$1"
}
function read_limits { awk '/Max open files/{print $4, $5}' "/proc/$target_pid/limits"; }
baseline=$(read_limits)
for enabled in false true true false true; do
  toggle_shield l1 "$enabled"
  toggle_shield l2 "$enabled"
  if [[ "$enabled" == true ]]; then
    "${target[@]}" iptables -S INPUT | grep -q pbl4-tv2-syn
    "${target[@]}" ip neigh show "$m" | grep -q PERMANENT
    [[ "$(read_limits)" == "1024 ${baseline#* }" ]]
  else
    if "${target[@]}" iptables -S INPUT | grep -q pbl4-tv2-syn; then exit 1; fi
    if "${target[@]}" ip neigh show "$m" | grep -q PERMANENT; then exit 1; fi
    [[ "$(read_limits)" == "$baseline" ]]
  fi
done
echo "PASS L1/L2 · ARP, SYN, nofile ($baseline → $(read_limits))"
function visit { "${peer[@]}" curl -sf --max-time 1 "http://$t:18000/api/system/health" >/dev/null; }
visit
sleep .6
getjson "$monitor/api/telemetry/packets" | "$python" -c '
import sys, json
rows = json.load(sys.stdin)["packets"]
print("packets", [(r["protocol"], r.get("tcp_flags")) for r in rows])
assert {"ARP","TCP","HTTP"} <= {r["protocol"] for r in rows}
assert any("SYN" in (row.get("tcp_flags") or []) for row in rows)
assert not any(row.get("payload_preview") or row.get("http_path") for row in rows)'
function change {
  post "$monitor/api/defense/blocklist/$1" "{\"ip\":\"$a\",\"enforcement\":\"L1_IPTABLES\"}" |
    "$python" -c 'import sys,json; assert json.load(sys.stdin)["l1_synced"]'
}
change block
change block
if visit; then echo "Missing drop";exit 1;fi
"${target[@]}" iptables -nvL INPUT | awk '/pbl4-tv2-ban/ {hits += $1; rules++} END {exit !(rules == 1 && hits > 0)}'
change unblock
visit
change block
# Monitor may start the simulated sequence, but cannot change speed or pause.
[[ $(curl -s -o /dev/null -w '%{http_code}' -X POST "http://$a:19090/demo/start") == 403 ]]
[[ $(curl -s -o /dev/null -w '%{http_code}' -H "Origin: http://$a:19090" -X POST "http://$a:19090/demo/pause") == 403 ]]
getjson -H "Origin: http://$a:19090" -X POST "http://$a:19090/demo/start" >/dev/null
getjson http://$a:19090/demo | "$python" -c 'import sys,json; assert json.load(sys.stdin)["running"]'
"${target[@]}" ip neigh show "$m" |grep PERMANENT
post "$monitor/api/lab/reset" '{}' | "$python" -c '
import sys, json
summary = json.load(sys.stdin)["reset_summary"]
print("God-View reset (ms)", summary["elapsed_ms"])
assert summary["elapsed_ms"] < 3000 and summary["target_app_reset"]'
getjson http://$a:19090/demo | "$python" -c 'import sys,json; assert not json.load(sys.stdin)["running"]'
[[ "$(read_limits)" == "$baseline" ]]
echo "PASS Monitor demo/start + reset · restored nofile $baseline"
"${target[@]}" iptables -S INPUT >"$work/rules"
"${target[@]}" iptables -C INPUT -p tcp --dport 65530 -j DROP
if grep -q pbl4 "$work/rules"; then exit 1; fi
"${target[@]}" ip -j neigh show "$m" | "$python" -c '
import json, sys
entry = json.load(sys.stdin)[0]
assert entry["lladdr"] == sys.argv[1] and "PERMANENT" not in entry["state"]' "$mac"
visit
post "$monitor/api/defense/auto-mitigation" '{"enabled":true,"auto_block_ip":true}' >/dev/null
post "$monitor/api/telemetry/packets" "{\"protocol\":\"TCP\",\"tcp_flags\":[\"RST\"],\"src_ip\":\"$a\",\"dst_ip\":\"$t\",\"metadata\":{\"fixture\":true}}" | "$python" -c 'import sys,json; assert json.load(sys.stdin)["rule_hits_count"]==1'
sleep .35
getjson "http://$t:18080/health" | "$python" -c 'import json,sys; assert json.load(sys.stdin)["blocked"]; print("PASS Auto mitigation (synthetic rule event)")'
post "$monitor/api/defense/auto-mitigation" '{"enabled":false}' >/dev/null
getjson -X DELETE "$monitor/api/defense/blocklist" | "$python" -c 'import sys,json;assert json.load(sys.stdin)["l1_synced"]'
visit
change block
"$python" integration/reset_network_os.py --lan --target-ip "$t" --peer-ip "$a"
visit
echo "PASS · LAN cô lập"
if [[ "${VERIFY_F4_ALL:-0}" == 1 ]]; then
  node scripts/verify-f4-all-integration.mjs --live --monitor "$monitor" --target "http://$t:18000" \
    --agent "http://$t:18080" --attacker "http://$a:19090"
fi
