#!/bin/bash
# Discard any appliance settings. No root, physical interfaces or host network fallback.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
[[ $EUID != 0 && ( $# == 0 || ( $# == 1 && $1 == --classifier ) ) ]] ||
    { echo "Run as a regular user. Optional argument --classifier." >&2; exit 2; }
cd -- "$(dirname -- "$(realpath "$0")")/.."
exec env -i PATH="$PATH" LANG=C.UTF-8 unshare --user --map-root-user \
    --net --mount --propagation private --pid --fork --kill-child --mount-proc \
    -- /usr/bin/python3 -B -s -E -m tools.traffic_workers_lab "$(id -u)" \
    "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" "$(readlink /proc/self/ns/user)" "$@"
