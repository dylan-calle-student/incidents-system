#!/usr/bin/env bash
# Grants the current user passwordless sudo for firewall and session expulsion commands
# Supports Debian/Ubuntu (UFW), Fedora/RHEL/Amazon Linux (Firewalld, systemd, iptables)
set -e

USER_NAME="${SUDO_USER:-$USER}"

echo "=========================================================="
echo "🛡️  Configuring Firewall & Expulsion Permissions for Sentinel"
echo "=========================================================="
echo "Target User: $USER_NAME"

SUDOERS_FILE="/etc/sudoers.d/sentinel-firewall"
COMMANDS="/usr/sbin/ufw, /usr/bin/firewall-cmd, /usr/sbin/iptables, /sbin/iptables, /usr/bin/loginctl, /usr/bin/systemctl, /usr/bin/pkill, /usr/bin/kill, /usr/bin/ss, /usr/sbin/ss, /usr/bin/tcpdump, /usr/sbin/tcpdump"
RULE="$USER_NAME ALL=(ALL) NOPASSWD: $COMMANDS"

echo "$RULE" | sudo tee "$SUDOERS_FILE" >/dev/null
sudo chmod 0440 "$SUDOERS_FILE"

echo "✅ Success! Rule added to $SUDOERS_FILE:"
echo "   $RULE"
echo ""
echo "Sentinel VPS can now execute firewall rules and expel unauthorized SSH sessions (SIGKILL) directly."
