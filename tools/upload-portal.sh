#!/bin/bash
# Install a tested portal update on the configured appliance using the existing
# app-only installer. SSH and sudo read any required passwords from the terminal.
set -euo pipefail
umask 077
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
if data.get("status") != "ok" or data.get("mode") not in ("monitor", "preview") or data.get("enforcement") is not False:
    sys.exit("Check portal health and internet mode before maintenance.")
print(data["mode"])'
}
mode=$(check_portal)
echo "Verified onboard HTTPS. Current mode is $mode."
# Copy only application files, never the checkout, local configuration or data.
files=(deploy/install.sh libertybridge/*.py libertybridge/guides/*.py libertybridge/schema.sql
    libertybridge/templates/*.html libertybridge/static/*.{css,js,svg})
for file in "${files[@]}"; do [[ -f $file && ! -L $file ]]; done
stage=$(ssh "${options[@]}" -T "$target" 'umask 077; mktemp -d /tmp/libertybridge.XXXXXXXX')
[[ $stage =~ ^/tmp/libertybridge\.[A-Za-z0-9]{8}$ ]]
tar -czf - "${files[@]}" | ssh "${options[@]}" -T "$target" "tar -xzf - -C '$stage'"
# Only refresh the web release. A different schema or worker implementation
# needs the separate commissioning procedure in the operating guide.
remote_install=$(cat <<'REMOTE'
set -e
work=$PWD
trap "rm -r -- $work" EXIT
for file in libertybridge/schema.sql libertybridge/*.py; do
    case "$file" in
        libertybridge/web.py|libertybridge/charts.py|libertybridge/pace.py|libertybridge/attribution.py|libertybridge/state.py) continue ;;
    esac
    cmp "$file" "/opt/libertybridge/current/$file"
done
sudo /usr/local/sbin/libertybridge backup
sudo bash deploy/install.sh --app-only
REMOTE
)
ssh "${options[@]}" -t "$target" "cd '$stage' && bash -ec '$remote_install'"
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
