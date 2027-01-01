#!/bin/bash
# Update the portal and optionally the already-running traffic workers.
# SSH and sudo read any required passwords from the terminal.
set -euo pipefail
umask 077
coverage=no
case "$#:${1:-}:${2:-}" in
    0::) release=portal ;;
    1:--monitor-update:) release=monitor ;;
    2:--monitor-update:--coverage) release=monitor; coverage=yes ;;
    1:--quota-update:) release=quota ;;
    2:--quota-update:--coverage) release=quota; coverage=yes ;;
    *) echo "Usage: bash tools/upload-portal.sh [--monitor-update | --quota-update] [--coverage]" >&2; exit 2 ;;
esac
cd "$(dirname "$(realpath "$0")")/.."
target=$(cat local/ssh-target)
url=$(cat local/admin-url)
[[ -n $target && $target != -* && $url == https://* && -s tools/local-known-hosts ]]
root=$(mktemp -d)
options=(-F /dev/null -o ForwardAgent=no -o ConnectTimeout=8
    -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o HostKeyAlgorithms=ssh-ed25519
    -o UserKnownHostsFile=tools/local-known-hosts -o GlobalKnownHostsFile=/dev/null
    -o ControlMaster=auto -o ControlPersist=60 -S "$root/socket")
if ! [[ -t 0 ]]; then options+=(-o BatchMode=yes); fi
cleanup() {
    if [[ -S "$root/socket" ]]; then
        ssh "${options[@]}" -O exit "$target" >/dev/null 2>&1 || true
    fi
    rm -f "$root/app.css"
    rmdir "$root" 2>/dev/null || true
}
trap cleanup EXIT

read_portal() {
    curl --proto '=https' --noproxy '*' --cacert local/libertybridge-root.crt \
        --fail --silent --show-error --max-time 8 "${url%/}/$1"
}
check_portal() {
    read_portal health |
        python3 -c 'import json,sys
data = json.load(sys.stdin)
release = sys.argv[1]
expected = ("monitor", "preview") if release == "portal" else (release,)
legacy = release == "monitor" and sys.argv[2] == "before" and data.get("status") == "degraded"
if ((data.get("status") != "ok" and not legacy) or data.get("mode") not in expected
        or data.get("enforcement") is not (release == "quota")):
    sys.exit("Check portal health and internet mode before maintenance.")
if release != "portal" and data.get("monitoring") is not True:
    sys.exit("A commissioned bridge with active monitoring is required.")
print("legacy-check" if legacy else data["mode"])' "$release" "${1:-after}"
}
mode=$(check_portal before)
remote_release=$release
if [[ $mode == legacy-check ]]; then
    echo "Degraded status. The appliance must confirm a legacy frame warning before maintenance." >&2
    mode=monitor
    remote_release=monitor-legacy
fi
echo "Verified onboard HTTPS. Current mode is $mode."
# Copy only application files, never the checkout, local configuration or data.
files=(deploy/install.sh deploy/install-updater.sh deploy/libertybridge-catalog.path deploy/policy-requests.conf
    deploy/libertybridge-network@.service deploy/libertybridge-interfaces.service
    libertybridge/*.py libertybridge/guides/*.py libertybridge/schema.sql libertybridge/policy_defaults.json
    libertybridge/templates/*.html libertybridge/static/*.{css,js,svg})
if [[ $release != portal ]]; then
    files+=(deploy/enable-monitor.sh deploy/bridge/ports
        deploy/libertybridge{,-crew,-monitor,-controller,-redirect,-shutdown,-upstream}.service)
fi
for file in "${files[@]}"; do [[ -f $file && ! -L $file ]]; done
stage=$(ssh "${options[@]}" -T "$target" 'umask 077; mktemp -d /tmp/libertybridge.XXXXXXXX')
[[ $stage =~ ^/tmp/libertybridge\.[A-Za-z0-9]{8}$ ]]
tar -czf - "${files[@]}" | ssh "${options[@]}" -T "$target" "tar -xzf - -C '$stage'"
# Worker updates require additional on-appliance checks before switching releases.
remote_install=$(cat <<'REMOTE'
set -eu
work=$PWD
trap "rm -r -- $work" EXIT
if [[ $1 != portal ]]; then
    update=--update
    if [[ $1 == quota ]]; then update=--quota-update; fi
    if [[ $1 == monitor-legacy ]]; then update=--update-legacy-frames; fi
    sudo bash deploy/enable-monitor.sh "$update"
    if [[ $2 == yes ]]; then
        sudo /usr/local/sbin/libertybridge coverage || echo "Update complete. Coverage sample unavailable." >&2
    fi
    exit
fi
if [[ -e /opt/libertybridge/.worker-update-lock ]]; then
    exec 7</opt/libertybridge/.worker-update-lock
    flock -n -s 7 || { echo "A worker update is in progress." >&2; exit 1; }
fi
for file in libertybridge/schema.sql libertybridge/policy_defaults.json libertybridge/*.py; do
    case "$file" in
        libertybridge/web.py|libertybridge/charts.py|libertybridge/pace.py|libertybridge/attribution.py|libertybridge/state.py) continue ;;
    esac
    cmp "$file" "/opt/libertybridge/current/$file"
done
sudo /usr/local/sbin/libertybridge backup
sudo bash deploy/install.sh --app-only
REMOTE
)
ssh "${options[@]}" -t "$target" "cd '$stage' && bash -ec '$remote_install' upload '$remote_release' '$coverage'"
for attempt in {1..12}; do
    if [[ $(check_portal 2>/dev/null) == "$mode" ]] &&
        read_portal static/app.css > "$root/app.css" &&
        cmp -s libertybridge/static/app.css "$root/app.css"; then
        echo "Portal updated. Verified HTTPS and unchanged internet mode."
        exit 0
    fi
    sleep 1
done
echo "Check the HTTPS listener and internet mode at the appliance." >&2
exit 1
