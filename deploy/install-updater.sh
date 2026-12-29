#!/bin/bash
# Install missing files and migrate only known stock updater units. Check for
# local changes before the portal or workers are interrupted.
set -euo pipefail
[[ $EUID == 0 && $# == 1 && ( $1 == --check || $1 == --install ) ]] || exit 2
cd "$(dirname "$(realpath "$0")")/.."

keys=/etc/libertybridge-updates
units=/etc/systemd/system
key=release-signing.pub
socket=libertybridge-update.socket
service=libertybridge-update@.service
# With NoNewPrivileges, explicitly setting User=root on Debian 13 can prevent
# runuser from switching to the service account. Use the system default instead.
previous_service=9a925f92bb442ec3b0baddfbf9fd8864174b167be9ebe4bc81a979e0870ce3b5

fail() { echo "Check the LibertyBridge updater file or directory: $1" >&2; exit 1; }
for dir in "$keys" "$units"; do
    [[ ! -L $dir ]] || fail "$dir"
    if [[ -e $dir ]]; then
        mode=$(stat -c %a "$dir")
        [[ -d $dir && $(stat -c %u "$dir") == 0 ]] && (( (8#$mode & 022) == 0 )) || fail "$dir"
    fi
done
openssl pkey -pubin -in "deploy/$key" -noout || fail "deploy/$key"
pending=()
for path in "$keys/$key" "$units/$socket" "$units/$service"; do
    source="deploy/${path##*/}"
    [[ -f $source && ! -L $source && ! -L $path ]] || fail "$path"
    if [[ -e $path ]]; then
        [[ -f $path && $(stat -c %u:%g:%a "$path") == 0:0:644 ]] || fail "$path"
        if cmp -s "$source" "$path"; then continue; fi
        [[ $path == "$units/$service" &&
           $(sha256sum "$path" | cut -d' ' -f1) == "$previous_service" ]] || fail "$path"
    fi
    pending+=("$path")
done
if [[ $1 == --check ]]; then exit 0; fi
if (( ${#pending[@]} )); then
    for path in "${pending[@]}"; do
        if [[ -e $path ]]; then
            replacement=$(mktemp "$units/.libertybridge-update.XXXXXXXX")
            trap 'rm -f -- "$replacement"' EXIT
            install -m 0644 "deploy/${path##*/}" "$replacement"
            mv -Tf "$replacement" "$path"
            trap - EXIT
        else
            install -D -m 0644 "deploy/${path##*/}" "$path"
        fi
    done
    systemctl daemon-reload
fi
if ! systemctl is-enabled --quiet "$socket" || ! systemctl is-active --quiet "$socket"; then
    systemctl enable --now "$socket"
fi
systemctl is-active --quiet "$socket"
