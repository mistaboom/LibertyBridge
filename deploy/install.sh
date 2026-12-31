#!/bin/bash
# Debian 13. Install from a trusted checkout or replace the app during maintenance.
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
if [[ ! -e $base && ! -L $base ]]; then install -d -m 0755 "$base"; fi
[[ -d $base && ! -L $base && $(stat -c %u "$base") == 0 ]] || exit 1
mode=$(stat -c %a "$base")
(( (8#$mode & 022) == 0 )) || { echo "Check permissions on $base." >&2; exit 1; }
exec 9>"$base/.install-lock"
flock -n 9
if "$app_only"; then
    test -L "$base/current"
    test -x /usr/local/sbin/libertybridge
    systemctl is-active --quiet libertybridge.service
    getent passwd libertybridge >/dev/null
    bash deploy/install-updater.sh --install-network
else
    if [[ -e $base/current || -L $base/current || -e /var/lib/libertybridge/libertybridge.sqlite3 ]]; then
        echo "An installation already exists. Use the verified release updater." >&2
        exit 1
    fi
    bash deploy/install-updater.sh --check
    units=()
    for file in deploy/*.service deploy/*.timer deploy/*.socket; do
        [[ $file != deploy/libertybridge-update* ]] || continue
        dest=/etc/systemd/system/${file##*/}
        if [[ -L $dest || -e $dest ]]; then
            echo "Review the existing unit before installation: $dest" >&2
            exit 1
        fi
        units+=("$file")
    done
    for dest in /usr/local/sbin/libertybridge{,-lan}; do
        if [[ -e $dest || -L $dest ]]; then
            echo "Review the existing command before installation: $dest" >&2
            exit 1
        fi
    done
fi
if getent passwd libertybridge >/dev/null; then
    [[ "$(getent passwd libertybridge | cut -d: -f6-)" = /var/lib/libertybridge:/usr/sbin/nologin ]]
    [[ "$(id -gn libertybridge)" = libertybridge ]]
else
    /usr/sbin/useradd --system --user-group --home-dir /var/lib/libertybridge --no-create-home --shell /usr/sbin/nologin libertybridge
fi
# Allow both portal services to submit public list URLs without giving the
# downloader access to their private state or changing existing unit files.
queue=/var/lib/libertybridge-policy-requests
if [[ -L $queue || ( -e $queue && ! -d $queue ) ]]; then
    echo "Review the policy request directory before installation." >&2
    exit 1
fi
queue_files=()
for item in libertybridge-catalog.path libertybridge{,-crew}.service.d/policy-requests.conf; do
    dest=/etc/systemd/system/$item
    if [[ -L ${dest%/*} || -L $dest ]] || { [[ -e $dest ]] && ! cmp -s "deploy/${item##*/}" "$dest"; }; then
        echo "Review the customized policy unit: $item" >&2
        exit 1
    fi
    if [[ ! -e $dest ]]; then queue_files+=("$dest"); fi
done
if [[ ! -d $queue ]]; then install -d -m 0750 -o libertybridge -g libertybridge "$queue"; fi
for dest in "${queue_files[@]}"; do
    install -D -m 0644 "deploy/${dest##*/}" "$dest"
done
release=$(mktemp -d "$base/release.XXXXXXXX")
chmod 0755 "$release"
for file in libertybridge/*.py libertybridge/guides/*.py libertybridge/schema.sql \
    libertybridge/policy_defaults.json libertybridge/templates/*.html libertybridge/static/*; do
    test -f "$file" && test ! -L "$file" || exit 1
    install -D -m 0644 "$file" "$release/$file"
done
# Only the matching release artifact belongs on the import path. A new
# directory also ensures a Python-only deployment never inherits an old build.
arch=$(dpkg --print-architecture)
reader=_packet_reader.abi3.so
if [[ $arch == amd64 || $arch == arm64 ]]; then
    file=deploy/$arch/$reader
    if [[ -e $file || -L $file ]]; then
        [[ ! -L deploy/$arch && -f $file && ! -L $file ]]
        install -m 0644 "$file" "$release/libertybridge/$reader"
        cmp "$file" "$release/libertybridge/$reader"
    fi
fi
if [[ -e $base/current ]]; then
    test -L "$base/current"
    ln -sfn "$(readlink "$base/current")" "$base/previous"
fi
ln -sfn "$release" "$base/next"
mv -Tf "$base/next" "$base/current"
if ! "$app_only"; then
    install -D -m 0755 deploy/libertybridge /usr/local/sbin/libertybridge
    install -D -m 0755 deploy/tls/configure-lan.sh /usr/local/sbin/libertybridge-lan
    install -m 0644 "${units[@]}" /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now libertybridge-network.socket
    systemctl enable libertybridge.service libertybridge-backup.timer libertybridge-interfaces.service
elif (( ${#queue_files[@]} )); then
    systemctl daemon-reload
    if [[ -f /etc/libertybridge-ports/lan-enabled ]] && systemctl is-enabled --quiet libertybridge-catalog.timer; then
        systemctl enable --now libertybridge-catalog.path
        systemctl start --no-block libertybridge-catalog.service
    fi
fi
systemctl restart libertybridge.service
# Backfilling historical usage on slow storage can delay the first health
# response. Bound the whole wait, including the cost of connection attempts.
deadline=$((SECONDS + 120))
while (( SECONDS < deadline )); do
    if /usr/bin/python3 -B -s -E -c 'import http.client as h,json
from libertybridge import __version__
c=h.HTTPConnection("127.0.0.1",8787,timeout=2)
c.request("GET","/health")
response=c.getresponse()
assert response.status == 200
body=json.load(response)
assert body.get("version") == __version__
assert body["status"] in ("ok","degraded") and body["mode"] in ("preview","monitor","quota","block","unknown")' 2>/dev/null && systemctl is-active --quiet libertybridge; then
        if ! "$app_only"; then
            systemctl start libertybridge-backup.timer
            bash deploy/install-updater.sh --install
        fi
        /usr/local/sbin/libertybridge status
        exit 0
    fi
    sleep 0.4
done
echo "Portal failed to start. Check journalctl -u libertybridge.service." >&2
exit 1
