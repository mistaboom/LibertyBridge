#!/bin/bash
# Debian 13. Run as root from a trusted, tested checkout with dependencies installed.
set -euo pipefail
umask 022
app_only=false
case "$#:${1:-}" in
    0:) ;;
    1:--app-only) app_only=true ;;
    *) echo "Usage: bash deploy/install.sh [--app-only]" >&2; exit 2 ;;
esac
[[ $EUID = 0 ]] || { echo "Run with sudo." >&2; exit 1; }
cd "$(dirname "$(realpath "$0")")/.."
/usr/bin/python3 -I -B -c 'import fastapi, jinja2, argon2, reportlab, uvicorn, zoneinfo; zoneinfo.ZoneInfo("America/Los_Angeles")'
test -r /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf
base=/opt/libertybridge
if "$app_only"; then
    test -L "$base/current"
    test -x /usr/local/sbin/libertybridge
    systemctl is-active --quiet libertybridge.service
    getent passwd libertybridge >/dev/null
fi
if getent passwd libertybridge >/dev/null; then
    [[ "$(getent passwd libertybridge | cut -d: -f6-)" = /var/lib/libertybridge:/usr/sbin/nologin ]]
    [[ "$(id -gn libertybridge)" = libertybridge ]]
else
    /usr/sbin/useradd --system --user-group --home-dir /var/lib/libertybridge --no-create-home --shell /usr/sbin/nologin libertybridge
fi
install -d -m 0755 "$base"
exec 9>"$base/.install-lock"
flock -n 9
release=$(mktemp -d "$base/release.XXXXXXXX")
chmod 0755 "$release"
for file in libertybridge/*.py libertybridge/guides/*.py libertybridge/schema.sql libertybridge/templates/*.html libertybridge/static/*; do
    test -f "$file" && test ! -L "$file" || exit 1
    install -D -m 0644 "$file" "$release/$file"
done
if [[ -e $base/current ]]; then
    test -L "$base/current"
    ln -sfn "$(readlink "$base/current")" "$base/previous"
fi
ln -sfn "$release" "$base/next"
mv -Tf "$base/next" "$base/current"
if ! "$app_only"; then
    install -D -m 0755 deploy/libertybridge /usr/local/sbin/libertybridge
    install -D -m 0755 deploy/tls/configure-lan.sh /usr/local/sbin/libertybridge-lan
    install -m 0644 deploy/*.service deploy/*.timer deploy/*.socket /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now libertybridge-network.socket
    systemctl enable libertybridge.service libertybridge-backup.timer
fi
systemctl restart libertybridge.service
for _ in {1..30}; do
    if /usr/bin/python3 -IB -c 'import http.client as h,json
c=h.HTTPConnection("127.0.0.1",8787,timeout=2)
c.request("GET","/health")
body=json.load(c.getresponse())
assert body["status"] in ("ok","degraded") and body["mode"] in ("preview","monitor","quota","block","unknown")' 2>/dev/null && systemctl is-active --quiet libertybridge; then
        if ! "$app_only"; then systemctl start libertybridge-backup.timer; fi
        /usr/local/sbin/libertybridge status
        exit 0
    fi
    sleep 0.4
done
echo "Portal failed to start. Check journalctl -u libertybridge.service." >&2
exit 1
