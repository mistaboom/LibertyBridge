#!/bin/bash
# No root or sudo, no host network fallback, no caller-supplied interfaces.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
if (( EUID == 0 )); then
    echo "Use a regular account." >&2
    exit 2
fi
module=tools.bridge_lab
if (( $# )); then
    if [[ $# != 1 || ( $1 != --throughput && $1 != --sustain && $1 != --packets ) ]]; then
        echo "Usage: bash tools/run-bridge-lab.sh [--throughput|--sustain|--packets]" >&2
        exit 2
    fi
    module=tools.bridge_perf
fi
cd -- "$(dirname -- "$(realpath "$0")")/.."
for tool in unshare nsenter setpriv ip nft ping python3 sysctl; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 2; }
done
exec env -i PATH="$PATH" LANG=C.UTF-8 unshare --user --map-root-user \
    --net --mount --propagation private --pid --fork --kill-child --mount-proc \
    -- /usr/bin/python3 -B -s -E -m "$module" "$(id -u)" \
    "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" "$(readlink /proc/self/ns/user)" "$@"
