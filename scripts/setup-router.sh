#!/usr/bin/env bash
# Rebuild the router-on-a-stick configuration on Ubuntu Server 24.04.
# Edit configs/ first: interface names, srv20 MAC address, AllowUsers.
set -euo pipefail

[ "$EUID" -eq 0 ] || { echo "Run as root: sudo ./scripts/setup-router.sh"; exit 1; }

DIR="$(cd "$(dirname "$0")/.." && pwd)"
CFG="$DIR/configs"
ADMIN_USER="${SUDO_USER:-user}"
KEYS="/home/$ADMIN_USER/.ssh/authorized_keys"

echo "[1/8] Packages"
apt-get update
apt-get install -y nftables dnsmasq fail2ban tcpdump nmap curl conntrack python3-systemd

echo "[2/8] Remove unneeded services"
if snap list nextcloud >/dev/null 2>&1; then snap remove --purge nextcloud; fi
for s in ModemManager multipathd open-iscsi iscsid apport open-vm-tools; do
  systemctl disable --now "$s" 2>/dev/null || true
done

echo "[3/8] Kernel hardening"
install -m 644 "$CFG/99-router.conf" /etc/sysctl.d/99-router.conf
sysctl --system >/dev/null

echo "[4/8] Network (netplan)"
install -m 600 "$CFG/60-router.yaml" /etc/netplan/60-router.yaml
netplan generate

echo "[5/8] dnsmasq"
install -m 644 "$CFG/vlans.conf" /etc/dnsmasq.d/vlans.conf
dnsmasq --test

echo "[6/8] nftables"
install -m 644 "$CFG/nftables.conf" /etc/nftables.conf
nft -c -f /etc/nftables.conf

echo "[7/8] SSH hardening"
install -m 644 "$CFG/00-hardening.conf" /etc/ssh/sshd_config.d/00-hardening.conf
if [ ! -s "$KEYS" ]; then
  echo "WARNING: no SSH key for $ADMIN_USER ($KEYS). Password login stays enabled."
  echo "Install a key (ssh-copy-id), then re-run this script."
  sed -i '/^PasswordAuthentication no/d' /etc/ssh/sshd_config.d/00-hardening.conf
fi
sshd -t
systemctl disable --now ssh.socket 2>/dev/null || true

echo "[8/8] fail2ban"
install -m 644 "$CFG/jail.local" /etc/fail2ban/jail.local

echo "Applying"
netplan apply
nft -f /etc/nftables.conf
systemctl enable --now nftables dnsmasq fail2ban ssh
systemctl restart dnsmasq fail2ban ssh

echo "Done. Verify:"
echo "  ip -br a ; sudo nft list ruleset ; sudo fail2ban-client status sshd ; sudo ss -tulpn"
