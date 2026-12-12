#!/bin/sh
# PacketGuard IDS 2 one-stop launcher. Works on Kali, Debian, Ubuntu, Raspberry Pi OS, Fedora/RHEL, Arch, openSUSE, Alpine.
# Everything is free/open source and runs locally: no cloud account, API key, or paid service is ever needed.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN="$ROOT/packetguard2"
cd "$ROOT"

say() { printf '\033[1;36m[packetguard]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[packetguard] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }
as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; elif command -v sudo >/dev/null 2>&1; then sudo "$@"; else die "need root: install sudo or run as root"; fi; }

have_pcap() { printf '#include <pcap.h>\nint main(void){return 0;}\n' | cc -x c - -lpcap -o /dev/null >/dev/null 2>&1; }

install_deps() {
    if command -v cc >/dev/null 2>&1 && command -v make >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 && have_pcap; then
        return 0
    fi
    say "Installing build dependencies (gcc, make, libpcap, python3)..."
    if command -v apt-get >/dev/null 2>&1; then as_root apt-get update -y && as_root apt-get install -y build-essential libpcap-dev python3 iproute2
    elif command -v dnf >/dev/null 2>&1; then as_root dnf install -y gcc make libpcap-devel python3 iproute
    elif command -v yum >/dev/null 2>&1; then as_root yum install -y gcc make libpcap-devel python3 iproute
    elif command -v pacman >/dev/null 2>&1; then as_root pacman -Sy --noconfirm base-devel libpcap python iproute2
    elif command -v zypper >/dev/null 2>&1; then as_root zypper --non-interactive install gcc make libpcap-devel python3 iproute2
    elif command -v apk >/dev/null 2>&1; then as_root apk add build-base libpcap-dev python3 iproute2 linux-headers
    else die "unknown package manager: install gcc, make, libpcap headers and python3 manually"; fi
    have_pcap || die "libpcap headers still missing after install"
}

build() {
    install_deps
    if [ ! -x "$BIN" ] || [ -n "$(find src web Makefile -newer "$BIN" -type f 2>/dev/null | head -1)" ]; then
        say "Building..."
        make -s all
    fi
}

default_iface() {
    i=$(ip route show default 2>/dev/null | awk '/default/ {for(n=1;n<=NF;n++) if($n=="dev"){print $(n+1); exit}}')
    [ -n "$i" ] || i=$(ip -o link show 2>/dev/null | awk -F': ' '$2!="lo"{print $2; exit}' | cut -d@ -f1)
    printf '%s' "${i:-eth0}"
}

usage() {
    cat <<USAGE
PacketGuard IDS 2 launcher

  ./packetguard.sh setup                  install deps, build and run the test-suite
  ./packetguard.sh demo                   synthetic traffic, no privileges needed; dashboard http://127.0.0.1:8080
  ./packetguard.sh live [IFACE] [-P]      live capture (auto-detects interface; -P = promiscuous)
  ./packetguard.sh replay FILE.pcap       analyse a capture offline and exit
  ./packetguard.sh install [IFACE]        install as a hardened systemd service (starts on boot)
  ./packetguard.sh uninstall              remove the systemd service (keeps /opt/packetguard2/logs)
  ./packetguard.sh status | logs          service status / follow the alert log
  ./packetguard.sh eval                   synthetic labelled smoke evaluation
  ./packetguard.sh interfaces             list capture interfaces
USAGE
}

cmd=${1:-help}; [ $# -gt 0 ] && shift
case "$cmd" in
    setup)    build; say "Running tests..."; make -s test; say "Ready. Try: ./packetguard.sh demo   or   ./packetguard.sh live";;
    demo)     build; say "Demo mode - dashboard: http://127.0.0.1:8080  (Ctrl+C to stop)"; exec "$BIN" --demo -d "$ROOT/demo-data";;
    live)
        build; IFACE=""; PROMISC=""
        for a in "$@"; do case "$a" in -P) PROMISC="-P";; *) IFACE="$a";; esac; done
        [ -n "$IFACE" ] || IFACE=$(default_iface)
        mkdir -p "$ROOT/logs"
        say "Live capture on $IFACE - dashboard: http://127.0.0.1:8080  (Ctrl+C to stop)"
        if [ "$(id -u)" -eq 0 ]; then exec "$BIN" -i "$IFACE" $PROMISC -d "$ROOT"; else exec sudo "$BIN" -i "$IFACE" $PROMISC -d "$ROOT"; fi;;
    replay)   [ $# -ge 1 ] || die "usage: ./packetguard.sh replay FILE.pcap"; build; exec "$BIN" -r "$1" -x -n -d "$ROOT";;
    install)  build; IFACE=${1:-$(default_iface)}; as_root env IFACE="$IFACE" sh "$ROOT/deploy/install.sh";;
    uninstall) as_root sh "$ROOT/deploy/uninstall.sh";;
    status)   exec systemctl status packetguard2 --no-pager;;
    logs)     if systemctl is-active --quiet packetguard2 2>/dev/null; then as_root tail -F /opt/packetguard2/logs/ids.log; else exec tail -F "$ROOT/logs/ids.log"; fi;;
    eval)     build; exec make -s eval;;
    interfaces) build; exec "$BIN" -L;;
    help|-h|--help) usage;;
    *) usage; exit 1;;
esac
