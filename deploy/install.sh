#!/bin/sh
# Installs PacketGuard IDS 2 as a hardened systemd service. Usage: sudo IFACE=eth0 ./deploy/install.sh   (IFACE optional)
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PREFIX=${PREFIX:-/opt/packetguard2}
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo $0" >&2; exit 1; }
command -v systemctl >/dev/null 2>&1 || { echo "systemd not found: run ./packetguard.sh live instead" >&2; exit 1; }
if [ ! -x "$ROOT/packetguard2" ]; then
  command -v make >/dev/null 2>&1 || { echo "Run ./packetguard.sh setup first (builds the binary)." >&2; exit 1; }
  make -C "$ROOT" all
fi
IFACE=${IFACE:-$(ip route show default 2>/dev/null | awk '/default/ {for(n=1;n<=NF;n++) if($n=="dev"){print $(n+1); exit}}')}
IFACE=${IFACE:-eth0}
if ! getent passwd packetguard >/dev/null 2>&1; then
  NOLOGIN=$(command -v nologin || echo /usr/sbin/nologin)
  useradd --system --home-dir /nonexistent --shell "$NOLOGIN" packetguard
fi
install -d -o packetguard -g packetguard -m 0750 "$PREFIX" "$PREFIX/logs"
install -d -o root -g packetguard -m 0770 "$PREFIX/config"
install -o root -g packetguard -m 0750 "$ROOT/packetguard2" "$PREFIX/packetguard2"
for f in "$ROOT"/config/*; do
  [ -e "$PREFIX/config/$(basename "$f")" ] || install -o root -g packetguard -m 0660 "$f" "$PREFIX/config/"
done
sed "s#-i eth0#-i $IFACE#" "$ROOT/deploy/packetguard2.service" > /etc/systemd/system/packetguard2.service
chmod 0644 /etc/systemd/system/packetguard2.service
systemctl daemon-reload
systemctl enable --now packetguard2
sleep 2
if ! systemctl is-active --quiet packetguard2; then
  echo "Service failed to start. Last log lines:" >&2
  journalctl -u packetguard2 -n 15 --no-pager >&2 || true
  exit 1
fi
printf '\nInstalled and started on interface %s.\nDashboard (this machine only): http://127.0.0.1:8080\nLogs: %s/logs/ids.log   Change interface: edit /etc/systemd/system/packetguard2.service\n' "$IFACE" "$PREFIX"
