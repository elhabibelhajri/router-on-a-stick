# Router-on-a-stick with Linux, nftables and NAT

Academic project (Network and Systems Engineering, LPIC topics: network configuration, packet filtering, NAT, system security).

A Linux VM routes between two VLANs over a single 802.1Q trunk, filters traffic with nftables under a default-deny policy, gives both VLANs Internet access through NAT, and exposes one service through a port forward. Security is the focus: kernel hardening, stateful firewall with logging, SSH keys only, fail2ban, service minimization, a restricted router output chain, automatic port-scan banning and documented tests (25 manual tests plus 43 automated checks).

## Topology

```
[pc10]  --access VLAN10--\
                           [Switch1] ==dot1q trunk== enp0s8 [Router] enp0s9 --[Switch2]--[NAT1]--> Internet
[pc20]  --access VLAN20--/                       (enp0s8.10 / enp0s8.20)         |
[srv20] --access VLAN20--/                                                  [wan-client]
```

The router also has `enp0s3` (VirtualBox host-only) for management from the host; it is disconnected while GNS3 runs the VM.

## Addressing

| Device | Interface | VLAN | Address | Gateway |
|---|---|---|---|---|
| Router | enp0s8.10 | 10 | 192.168.10.1/24 | none |
| Router | enp0s8.20 | 20 | 192.168.20.1/24 | none |
| Router | enp0s9 | WAN | DHCP from GNS3 NAT node (192.168.223.0/24) | automatic |
| pc10 | enp0s3 | 10 | DHCP 192.168.10.100-150 | 192.168.10.1 |
| pc20 | enp0s3 | 20 | DHCP 192.168.20.100-150 | 192.168.20.1 |
| srv20 | enp0s3 | 20 | 192.168.20.10 (DHCP reservation) | 192.168.20.1 |
| wan-client | enp0s3 | WAN | DHCP from the NAT node | NAT node |

## Security policy

| Flow | Policy |
|---|---|
| VLAN 10 to VLAN 20 | SSH, HTTP, HTTPS and ping only |
| VLAN 20 to VLAN 10 | Blocked, logged (replies allowed through connection tracking) |
| VLAN 10 to Internet | Allowed |
| VLAN 20 to Internet | HTTP, HTTPS, NTP only (DNS goes through the router) |
| To the router | DHCP, DNS, rate-limited ping; SSH from VLAN 10 and from the management adapter only |
| WAN to the router | Dropped; only TCP 8080 is forwarded to srv20:80 |
| From the router (output) | DHCP, DNS, NTP, HTTP, HTTPS and ping only |
| Scanner or brute-force source | Banned 10 minutes (nftables set `blocklist4`, fail2ban) |

Controls: default-deny input and forward, stateful inspection, anti-spoofing rules on input and forward plus `rp_filter` and `log_martians`, default-deny output chain, dynamic port-scan ban, rate-limited logging of drops, SSH key authentication with passwords disabled (except from the management host), `MaxAuthTries 3`, sshd bound to two addresses, fail2ban (3 failures, 10 minute ban), SYN cookies, IPv6 disabled, unneeded services removed.

## Repository layout

```
configs/    60-router.yaml, 99-router.conf, vlans.conf, nftables.conf, 00-hardening.conf, jail.local
scripts/    setup-router.sh
tests/      test-plan.md (expected versus actual), run-tests.sh (automated checks)
docs/       full project report (French, Word)
evidence/   screenshots for tests 21 to 25 and the topology
```

## Quick start (Ubuntu Server 24.04 router)

1. Edit `configs/`: interface names, the srv20 MAC address in `vlans.conf`, `AllowUsers` and the management address in `00-hardening.conf`.
2. Install your SSH public key on the router (`ssh-copy-id`), then run:
   ```
   sudo ./scripts/setup-router.sh
   ```
3. Verify:
   ```
   ip -br a
   sudo nft list ruleset
   sudo fail2ban-client status sshd
   sudo ss -tulpn
   ```

## Notes and lessons learned

- The GNS3 switch carries the tags; the router needs `link: enp0s8` VLAN subinterfaces and forwarding enabled.
- Ubuntu 24.04 starts sshd through `ssh.socket`, which ignores `ListenAddress`; the socket is disabled.
- `00-hardening.conf` is named so it sorts before `50-cloud-init.conf`, because sshd keeps the first value it reads.
- The firewall deletes and recreates its own tables instead of `flush ruleset`, so fail2ban's table survives reloads.
- The base VM image shipped a Nextcloud snap that listened on port 80; it was removed from every machine.
- Spoofed packets are dropped first by the kernel (`rp_filter`); the nftables SPOOF and FWD-SPOOF rules are a second layer, proven by temporarily setting `rp_filter` to 0 (tests 22 and 23).
- The anti-spoofing rules must also exist in the forward chain: without them a spoofed VLAN 20 packet would be forwarded to the Internet.

## Automated tests

`tests/run-tests.sh` replays the repeatable checks and prints PASS or FAIL. It changes nothing and never triggers a ban. Run one role per machine:

```
sudo bash tests/run-tests.sh router      # 23 checks
bash tests/run-tests.sh pc10             # 10 checks
PC10_IP=192.168.10.128 bash tests/run-tests.sh pc20   # 7 checks
ROUTER_WAN=192.168.223.129 bash tests/run-tests.sh wan  # 3 checks
```

Attack tests that change the router state (spoofing with `rp_filter` off, brute force, port scan) stay manual; see `tests/test-plan.md`.

## Report

The full report (French) is in `docs/Rapport_Router_on_a_stick_final.docx`.

## iptables versus nftables

| Aspect | iptables | nftables |
|---|---|---|
| Tables and chains | Fixed tables, built-in chains | User-defined |
| IPv4 and IPv6 | Separate tools | One `inet` family |
| Multiple values | Many rules or ipset | Native sets: `{ 22, 80, 443 }` |
| Reload | Rule by rule | Atomic ruleset load |
| Status | Legacy, often a wrapper over nftables | Default on Debian, Ubuntu and RHEL |
