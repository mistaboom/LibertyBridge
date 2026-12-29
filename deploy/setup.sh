#!/bin/bash
# One verified release can bootstrap a dedicated Debian host or adopt an
# existing installation. The updater never invokes apt or changes IP settings.
set -euo pipefail
[[ $EUID == 0 && $# == 0 ]] || { echo "Run as root without arguments." >&2; exit 2; }
export PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin
umask 022
cd "$(dirname "$(realpath "$0")")/.."
. /etc/os-release
if [[ $ID != debian || ${VERSION_ID:-} != 13 || ! -d /run/systemd/system ]]; then
    echo "Use a Debian 13 host running systemd." >&2
    exit 1
fi

if [[ -L /opt/libertybridge/current ]]; then
    exec /bin/bash deploy/apply-release.sh
fi
if [[ -e /opt/libertybridge/current || -e /var/lib/libertybridge ||
      -e /etc/libertybridge-ports || -e /etc/libertybridge-crew ]]; then
    echo "An incomplete or configured installation needs review before setup." >&2
    exit 1
fi

packages=(python3 python3-fastapi python3-uvicorn python3-argon2 python3-jinja2
          python3-reportlab fonts-dejavu-core tzdata openssl iproute2 nftables
          ca-certificates publicsuffix passwd util-linux)
missing=()
for package in "${packages[@]}"; do
    if [[ $(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null) != installed ]]; then
        missing+=("$package")
    fi
done
if (( ${#missing[@]} )); then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        --no-remove --no-upgrade "${missing[@]}"
fi
/bin/bash deploy/install.sh

echo "The local portal is ready. Keep Debian's DHCP configuration for a new appliance."
echo "No network interfaces, DNS settings or bridge connections have been changed."
if [[ ! -t 0 ]]; then
    echo "Open a terminal and run sudo /usr/local/sbin/libertybridge bootstrap-admin"
    echo "For LAN access, run sudo /usr/local/sbin/libertybridge-lan INTERFACE --admin"
    exit 0
fi
if ! /usr/local/sbin/libertybridge bootstrap-admin; then
    echo "To retry, run sudo /usr/local/sbin/libertybridge bootstrap-admin" >&2
    exit 1
fi
ip -br -4 address show scope global
read -r -p "LAN interface for HTTPS (Enter keeps local access only) > " interface
if [[ -n $interface ]]; then
    read -r -p "Allow administrator access over this LAN? [y/N] " allow
    options=()
    if [[ $allow == [yY] || $allow == [yY][eE][sS] ]]; then options+=(--admin); fi
    /usr/local/sbin/libertybridge-lan "$interface" "${options[@]}"
    echo "Verify the displayed root certificate fingerprint before signing in."
fi
echo "Set your vessel name and links in Administration under Vessel & services."
