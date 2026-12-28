#!/bin/bash
# Dedicated, temporary Firefox profile. No changes to the user's trust database.
set -euo pipefail
umask 077
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
seed="$root/local/onboard-nss.db"
url=$(cat "$root/local/admin-url")
[[ "$url" = https://* && -s "$seed" ]] || { echo "No onboard profile configured." >&2; exit 1; }
profile=$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/libertybridge.XXXXXXXX")
trap 'rm -r --one-file-system -- "$profile"' EXIT
cp "$seed" "$profile/cert9.db"
firefox-esr --no-remote --profile "$profile" "$url"
