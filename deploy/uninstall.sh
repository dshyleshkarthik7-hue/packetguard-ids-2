#!/bin/sh
# Removes the PacketGuard IDS 2 service and binary. Logs/config in /opt/packetguard2 are kept unless PURGE=1.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo $0" >&2; exit 1; }
systemctl disable --now packetguard2 2>/dev/null || true
rm -f /etc/systemd/system/packetguard2.service
systemctl daemon-reload 2>/dev/null || true
rm -f /opt/packetguard2/packetguard2
[ "${PURGE:-0}" = 1 ] && rm -rf /opt/packetguard2 && userdel packetguard 2>/dev/null || true
echo "PacketGuard IDS 2 removed. (Set PURGE=1 to also delete /opt/packetguard2 and the packetguard user.)"
