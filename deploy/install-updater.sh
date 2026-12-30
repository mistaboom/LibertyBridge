#!/bin/bash
# Install missing files and migrate only known stock units. Check for
# local changes before the portal or workers are interrupted.
set -euo pipefail
[[ $EUID == 0 && $# == 1 ]] || exit 2
cd "$(dirname "$(realpath "$0")")/.."

units=/etc/systemd/system
case "$1" in
    --check|--install)
        keys=/etc/libertybridge-updates
        key=release-signing.pub
        socket=libertybridge-update.socket
        service=libertybridge-update@.service
        # With NoNewPrivileges, explicitly setting User=root on Debian 13 can
        # prevent runuser from switching to the service account.
        previous_service=9a925f92bb442ec3b0baddfbf9fd8864174b167be9ebe4bc81a979e0870ce3b5
        dirs=("$keys" "$units")
        files=("$keys/$key" "$units/$socket" "$units/$service")
        ;;
    --check-network|--install-network)
        # Add read-only link discovery to the stock network helper. The boot
        # service consumes reviewed assignments only on the next startup.
        service=libertybridge-network@.service
        previous_service=3887207b7006d83a4ec2983cebfdb7e801639f1cf10f637eea8afe487e9cf015
        boot=libertybridge-interfaces.service
        dirs=("$units")
        files=("$units/$service" "$units/$boot")
        ;;
    *) exit 2 ;;
esac

fail() { echo "Check the LibertyBridge installation file or directory: $1" >&2; exit 1; }
for dir in "${dirs[@]}"; do
    [[ ! -L $dir ]] || fail "$dir"
    if [[ -e $dir ]]; then
        mode=$(stat -c %a "$dir")
        [[ -d $dir && $(stat -c %u "$dir") == 0 ]] && (( (8#$mode & 022) == 0 )) || fail "$dir"
    fi
done
if [[ $1 == *-network ]]; then
    [[ -f $units/$service ]] || fail "$units/$service"
else
    openssl pkey -pubin -in "deploy/$key" -noout || fail "deploy/$key"
fi
pending=()
for path in "${files[@]}"; do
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
if [[ $1 == --check* ]]; then exit 0; fi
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
if [[ $1 == --install-network ]]; then
    if ! systemctl is-enabled --quiet "$boot"; then systemctl enable "$boot"; fi
    exit 0
fi
if ! systemctl is-enabled --quiet "$socket" || ! systemctl is-active --quiet "$socket"; then
    systemctl enable --now "$socket"
fi
systemctl is-active --quiet "$socket"
