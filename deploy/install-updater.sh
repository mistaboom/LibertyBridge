#!/bin/bash
# Only install missing updater files. A different trust key or customized unit
# requires explicit local review before the portal or workers are interrupted.
set -euo pipefail
[[ $EUID == 0 && $# == 1 && ( $1 == --check || $1 == --install ) ]] || exit 2
cd "$(dirname "$(realpath "$0")")/.."

keys=/etc/libertybridge-updates
units=/etc/systemd/system
key=release-signing.pub
socket=libertybridge-update.socket
service=libertybridge-update@.service

fail() { echo "Check the LibertyBridge updater file or directory: $1" >&2; exit 1; }
for dir in "$keys" "$units"; do
    [[ ! -L $dir ]] || fail "$dir"
    if [[ -e $dir ]]; then
        mode=$(stat -c %a "$dir")
        [[ -d $dir && $(stat -c %u "$dir") == 0 ]] && (( (8#$mode & 022) == 0 )) || fail "$dir"
    fi
done
openssl pkey -pubin -in "deploy/$key" -noout || fail "deploy/$key"
missing=()
for path in "$keys/$key" "$units/$socket" "$units/$service"; do
    source="deploy/${path##*/}"
    [[ -f $source && ! -L $source && ! -L $path ]] || fail "$path"
    if [[ -e $path ]]; then
        [[ -f $path && $(stat -c %u:%g:%a "$path") == 0:0:644 ]] &&
            cmp -s "$source" "$path" || fail "$path"
    else
        missing+=("$path")
    fi
done
if [[ $1 == --check ]]; then exit 0; fi
if (( ${#missing[@]} )); then
    for path in "${missing[@]}"; do
        install -D -m 0644 "deploy/${path##*/}" "$path"
    done
    systemctl daemon-reload
fi
if ! systemctl is-enabled --quiet "$socket" || ! systemctl is-active --quiet "$socket"; then
    systemctl enable --now "$socket"
fi
systemctl is-active --quiet "$socket"
