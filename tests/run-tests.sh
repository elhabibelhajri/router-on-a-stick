#!/usr/bin/env bash
# Automated tests for the router-on-a-stick lab.
#
# Usage:
#   sudo ./run-tests.sh router     (on Router_LPIC1)
#   ./run-tests.sh pc10            (on pc10, VLAN 10)
#   ./run-tests.sh pc20            (on pc20, VLAN 20)
#   ./run-tests.sh wan             (on wan-client)
#
# Optional variables: PC10_IP (default 192.168.10.128), ROUTER_WAN (default 192.168.223.129)
#
# Safe by design: read-only checks and normal traffic only.
# It never triggers the port-scan ban and never changes the configuration.

ROLE="${1:-}"
SRV20="192.168.20.10"
PC10_IP="${PC10_IP:-192.168.10.128}"
ROUTER_WAN="${ROUTER_WAN:-192.168.223.129}"
PASS=0
FAIL=0

if [ -t 1 ]; then G=$'\e[32m'; R=$'\e[31m'; N=$'\e[0m'; else G=""; R=""; N=""; fi

ok()  { printf "  [%sPASS%s] %s\n" "$G" "$N" "$1"; PASS=$((PASS + 1)); }
bad() { printf "  [%sFAIL%s] %s\n" "$R" "$N" "$1"; FAIL=$((FAIL + 1)); }

# expect_ok "description" command...   : the command must succeed
expect_ok() {
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi
}

# expect_fail "description" command... : the command must fail
expect_fail() {
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi
}

# expect_match "description" "command string" "regex" : output must match the regex
expect_match() {
  if eval "$2" 2>/dev/null | grep -Eq "$3"; then ok "$1"; else bad "$1"; fi
}

# count_ge "description" "command string" "pattern" min : at least min matching lines
count_ge() {
  local n
  n=$(eval "$2" 2>/dev/null | grep -c "$3")
  if [ "$n" -ge "$4" ]; then ok "$1 ($n found)"; else bad "$1 (found $n, expected at least $4)"; fi
}

# expect_dropped "description" host port : the connection must TIME OUT (silent drop).
# A fast "connection refused" does not count, because it would not prove the firewall acted.
expect_dropped() {
  local s e rc
  s=$(date +%s.%N)
  nc -z -w 3 "$2" "$3" >/dev/null 2>&1
  rc=$?
  e=$(date +%s.%N)
  if [ "$rc" -ne 0 ] && awk "BEGIN { exit !($e - $s >= 2.5) }"; then
    ok "$1"
  else
    bad "$1"
  fi
}

# Packet counter of the last rule of the router output chain (OUTPUT-DROP)
out_drops() {
  nft list chain inet filter output | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' | tail -1
}

run_router() {
  echo "== Router =="
  echo "-- Kernel"
  expect_match "ip_forward enabled" "sysctl -n net.ipv4.ip_forward" '^1$'
  expect_match "rp_filter enabled (all)" "sysctl -n net.ipv4.conf.all.rp_filter" '^1$'
  expect_match "rp_filter enabled (enp0s8.10)" "cat /proc/sys/net/ipv4/conf/enp0s8.10/rp_filter" '^1$'
  expect_match "rp_filter enabled (enp0s8.20)" "cat /proc/sys/net/ipv4/conf/enp0s8.20/rp_filter" '^1$'
  expect_match "SYN cookies enabled" "sysctl -n net.ipv4.tcp_syncookies" '^1$'
  expect_match "IPv6 disabled" "sysctl -n net.ipv6.conf.all.disable_ipv6" '^1$'

  echo "-- Firewall"
  expect_ok "nftables.conf syntax valid" nft -c -f /etc/nftables.conf
  count_ge "default-deny policies (input, forward, output)" "nft list ruleset" 'policy drop' 3
  count_ge "forward anti-spoofing log rules" "nft list chain inet filter forward" 'FWD-SPOOF' 3
  count_ge "input anti-spoofing log rules" "nft list chain inet filter input" 'SPOOF' 2
  count_ge "blocklist rules (input + forward)" "nft list ruleset" '@blocklist4 counter' 2
  expect_ok "set blocklist4 exists" nft list set inet filter blocklist4
  expect_ok "set portscan4 exists" nft list set inet filter portscan4
  expect_match "masquerade on WAN" "nft list table ip nat" 'masquerade'
  expect_match "DNAT 8080 to srv20" "nft list table ip nat" 'dnat to 192.168.20.10:80'

  echo "-- Router outbound traffic"
  expect_ok "WAN ping 8.8.8.8" ping -c 2 -W 2 8.8.8.8
  expect_ok "HTTPS to Internet" curl -sI -m 8 https://example.com
  expect_ok "DNS resolution" getent hosts example.com
  local before after
  before=$(out_drops)
  nc -z -w 3 8.8.8.8 22 >/dev/null 2>&1
  after=$(out_drops)
  if [ -n "$before" ] && [ -n "$after" ] && [ "$after" -gt "$before" ]; then
    ok "outbound TCP 22 dropped by output chain (counter $before -> $after)"
  else
    bad "outbound TCP 22 dropped by output chain (counter $before -> $after)"
  fi

  echo "-- Services"
  expect_fail "sshd is not listening on all interfaces" \
    bash -c "ss -tlnH | grep -Eq '(0\.0\.0\.0|\*|\[::\]):22[[:space:]]'"
  expect_match "sshd listens on 192.168.10.1" "ss -tlnH" '192\.168\.10\.1:22'
  expect_ok "fail2ban sshd jail active" fail2ban-client status sshd
  expect_ok "nftables enabled at boot" systemctl is-enabled nftables
  expect_ok "dnsmasq running" systemctl is-active dnsmasq
}

run_pc10() {
  echo "== pc10 (VLAN 10) =="
  expect_match "address in 192.168.10.0/24" "ip -4 -br a" '192\.168\.10\.'
  expect_ok "gateway reachable" ping -c 2 -W 2 192.168.10.1
  expect_ok "inter-VLAN ping to srv20" ping -c 2 -W 2 "$SRV20"
  expect_match "HTTP to srv20 returns 200" "curl -sI -m 5 http://$SRV20" ' 200'
  expect_dropped "VLAN 10 -> srv20 port 3306 dropped" "$SRV20" 3306
  expect_ok "Internet ping" ping -c 2 -W 2 8.8.8.8
  expect_ok "HTTPS to Internet" curl -sI -m 8 https://example.com
  expect_match "DNS through the router" "getent hosts example.com" 'example'
  expect_ok "SSH to router with key" ssh -o BatchMode=yes -o ConnectTimeout=5 user@192.168.10.1 true
  expect_match "SSH to router: password login refused" \
    "ssh -o PubkeyAuthentication=no -o BatchMode=yes -o ConnectTimeout=5 user@192.168.10.1 true 2>&1" \
    'Permission denied'
}

run_pc20() {
  echo "== pc20 (VLAN 20) =="
  expect_match "address in 192.168.20.0/24" "ip -4 -br a" '192\.168\.20\.'
  expect_ok "gateway reachable" ping -c 2 -W 2 192.168.20.1
  expect_ok "HTTP to srv20 (same VLAN)" curl -sI -m 5 "http://$SRV20"
  expect_ok "HTTPS to Internet" curl -sI -m 8 https://example.com
  expect_dropped "Internet SSH dropped (VLAN 20 policy)" github.com 22
  expect_fail "VLAN 20 -> VLAN 10 ping blocked (PC10_IP=$PC10_IP)" ping -c 2 -W 2 "$PC10_IP"
  expect_dropped "SSH to router from VLAN 20 dropped" 192.168.10.1 22
}

run_wan() {
  echo "== wan-client =="
  expect_match "DNAT: 8080 returns the srv20 page" "curl -sI -m 6 http://$ROUTER_WAN:8080" ' 200'
  expect_dropped "router SSH (22) not exposed on WAN" "$ROUTER_WAN" 22
  expect_dropped "router HTTP (80) not exposed on WAN" "$ROUTER_WAN" 80
}

echo "Host: $(hostname)   Date: $(date '+%Y-%m-%d %H:%M:%S')"
case "$ROLE" in
  router)
    [ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo ./run-tests.sh router"; exit 2; }
    run_router ;;
  pc10) run_pc10 ;;
  pc20) run_pc20 ;;
  wan)  run_wan ;;
  *)
    echo "Usage: ./run-tests.sh router|pc10|pc20|wan"
    exit 2 ;;
esac

echo
echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
