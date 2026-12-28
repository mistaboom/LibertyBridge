#!/bin/bash
# Pin the LAN adapter explicitly. Read the local address again at boot.
set -euo pipefail
umask 077
[[ $EUID = 0 ]] || { echo "Run with sudo." >&2; exit 1; }
interface=${1:?usage: libertybridge-lan INTERFACE [--admin]}
[[ $interface =~ ^[a-zA-Z0-9_.:-]{1,15}$ && $# -le 2 ]]
admin=0
case "${2:-}" in
    --admin) admin=1 ;;
    "") ;;
    *) exit 1 ;;
esac
cd /opt/libertybridge/current
/usr/bin/python3 -B -s -E -c '
import json, subprocess, sys
from libertybridge.portal import interface_address
ip = interface_address(json.loads(subprocess.check_output(
    ["/usr/bin/ip", "-j", "-4", "addr", "show", "scope", "global"])), sys.argv[1])
print(f"Selected https://{ip}/")
' "$interface"
dir=/etc/libertybridge-crew
install -d -m 0700 "$dir"
cd "$dir"
envfile=$(mktemp ./lan.XXXXXXXX)
trap 'rm -f -- "$envfile"' EXIT
printf 'LB_INTERFACE=%s\nLB_WEB_ADMIN=%s\nLB_ENABLE_NETWORK=%s\n' "$interface" "$admin" "$admin" > "$envfile"
mv -T "$envfile" lan.env
systemctl start libertybridge-tls.service
systemctl enable libertybridge-crew.service
systemctl enable --now libertybridge-tls.timer
systemctl restart libertybridge-crew.service
openssl x509 -in current/root.crt -noout -subject -dates -sha256 -fingerprint
