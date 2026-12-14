# Test plan: expected versus actual

Lab: GNS3 with Ubuntu Server 24.04 VMs. Evidence: file names in `evidence/`.

| # | Test | Command (from) | Expected | Actual | Result |
|---|---|---|---|---|---|
| 1 | 802.1Q tags on the trunk | `tcpdump -i enp0s8 -e -n icmp` (router), ping from pc10 | Frames tagged vlan 10 then vlan 20 | Request in vlan 10 from pc10, same packet in vlan 20 to srv20, replies back | Pass |
| 2 | DHCP per VLAN | `ip -br a` (pc10, pc20) | Addresses from each VLAN pool | pc10 192.168.10.128, pc20 192.168.20.106, srv20 192.168.20.10 (reserved) | Pass |
| 3 | Inter-VLAN routing | `ping 192.168.20.10` (pc10) | Replies, one routing hop | 3/3 replies, ttl=63 | Pass |
| 4 | VLAN 10 to VLAN 20 HTTP | `curl -I http://192.168.20.10` (pc10) | 200 OK | 200 OK, nginx | Pass |
| 5 | VLAN 10 to VLAN 20 other port | `nc -zv -w 3 192.168.20.10 3306` (pc10) | Timeout, logged | Timed out, FWD-DROP logged with DPT=3306 | Pass |
| 6 | VLAN 20 to VLAN 10 | `ping 192.168.10.128` (pc20) | Blocked, logged | 100% loss, V20-TO-V10 logged, counter incremented | Pass |
| 7 | VLAN 20 Internet HTTPS | `curl -I https://example.com` (pc20) | Works through NAT | HTTP/2 200 | Pass |
| 8 | VLAN 20 Internet SSH | `nc -zv -w 3 github.com 22` (pc20) | Blocked | Timed out | Pass |
| 9 | SSH to router from VLAN 10 | `ssh user@192.168.10.1` (pc10) | Key login, no password | Logged in without password | Pass |
| 10 | SSH to router from VLAN 20 | `ssh -o ConnectTimeout=5 user@192.168.10.1` (pc20) | Timeout | Connection timed out | Pass |
| 11 | Password login refused | `ssh -o PubkeyAuthentication=no user@192.168.10.1` (pc10) | Permission denied (publickey) | Permission denied (publickey) | Pass |
| 12 | Port scan of the router | `sudo nmap -Pn -p 1-1000 192.168.20.1` (pc20) | Filtered | 999 filtered, 53/tcp open (DNS, intended) | Pass |
| 13 | IP spoofing | `sudo hping3 -a 192.168.10.5 -S -p 80 -c 3 192.168.20.1` (pc20) | Dropped, logged | 0 received; kernel logged martian source lines (rp_filter acts before nftables) | Pass |
| 14 | SSH brute force | 6 failed logins from pc10 | Ban after 3 failures | Banned after 3; next attempts "Connection refused"; address in nft set f2b-table | Pass |
| 15 | SYN flood | `hping3 -S -p 22 -i u1000 192.168.10.1` (pc10) | Router stays responsive | 5/5 pings during flood, ssh active, 73,773 packets dropped | Pass |
| 16 | Port forward (DNAT) | `curl -I http://192.168.223.129:8080` (wan-client) | Page of srv20 | 200 OK, nginx; conntrack shows dport=8080 translated to 192.168.20.10 | Pass |
| 17 | WAN exposure | `nc` to 22 and 80, `nmap -p 1-1000` (wan-client) | Filtered | Timeouts, 1000 ports filtered | Pass |
| 18 | Service audit | `sudo ss -tulpn` (router) | Only needed listeners | sshd (10.1 and mgmt only), dnsmasq (53, 67), local resolver, DHCP client | Pass |
| 19 | IPv6 disabled | `ip -br a`, `ss -tulpn | grep fe80` (router) | No fe80 addresses | None after netplan link-local fix and dnsmasq restart | Pass |
| 20 | Persistence | reboot, then `ip -br a`, `nft list ruleset`, `fail2ban-client status sshd` | Everything restored | Addresses, ruleset, jail and key login all back | Pass |
| 21 | Router output restriction | `nc -zv -w 3 example.com 22` (router) | Blocked, logged; curl, apt and DNS still work | Timed out, 6 OUTPUT-DROP lines with DPT=22, counter 6 | Pass |
| 22 | Anti-spoofing, input chain (rp_filter off) | `sudo hping3 -a 192.168.10.5 -S -p 80 -c 3 192.168.20.1` (pc20) | Dropped by nftables, logged | 0 received, 3 SPOOF20 lines with SRC=192.168.10.5 | Pass |
| 23 | Anti-spoofing, forward chain (rp_filter off) | `sudo hping3 -a 192.168.10.5 -S -p 443 -c 3 8.8.8.8` (pc20) | Dropped by nftables, logged | 0 received, 3 FWD-SPOOF20 lines (OUT=enp0s9, TTL 63) | Pass |
| 24 | Automatic port-scan ban | `sudo nmap -Pn -p 1-1000 192.168.20.1` (pc20) | Scanner added to blocklist4 | 192.168.20.106 in blocklist4 for 10 min, PORTSCAN log line, ping to router 100% loss, restored after `nft flush set` | Pass |
| 25 | Automated suite | `sudo bash run-tests.sh router`, `bash run-tests.sh pc10`, `bash run-tests.sh pc20`, `bash run-tests.sh wan` | All checks PASS | router 23/23, pc10 10/10, pc20 7/7, wan-client 3/3 (43 checks) | Pass |

Tests 22 and 23 were run with `rp_filter` temporarily set to 0 (restored to 1 afterwards), so that spoofed packets reach nftables instead of being dropped by the kernel first. Screenshots for tests 21 to 25 are in `evidence/`; the earlier ones are in the report (`docs/`).
