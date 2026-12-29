#!/bin/bash
# Use the existing rootless supervisor checks before operating the test table.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID != 0 && $# == 0 ]] || exit 2
cd -- "$(dirname -- "$(realpath "$0")")/.."
exec env -i PATH="$PATH" LANG=C.UTF-8 unshare --user --map-root-user \
    --net --mount --propagation private --pid --fork --kill-child --mount-proc \
    -- /usr/bin/python3 -B -s -E -m tools.traffic_rules_lab "$(id -u)" \
    "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" "$(readlink /proc/self/ns/user)"
