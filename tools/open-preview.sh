#!/bin/bash
# Laptop only. The optional project-local pin keeps the system known_hosts file untouched.
set -eu
here="$(cd -- "$(dirname -- "$0")" && pwd)"
configured=""
if [[ -r "$here/../local/ssh-target" ]]; then
    configured=$(cat "$here/../local/ssh-target")
fi
target=${1:-$configured}
: "${target:?Specify the SSH destination as user@host}"
[[ "$target" != -* ]] || exit 2
options=(-F /dev/null -o ExitOnForwardFailure=yes -o ForwardAgent=no -o ConnectTimeout=8
    -o ServerAliveInterval=20 -o ServerAliveCountMax=3 -o UpdateHostKeys=no)
if [[ -s "$here/local-known-hosts" && "$target" = "$configured" ]]; then
    options+=(-o "UserKnownHostsFile=$here/local-known-hosts" -o GlobalKnownHostsFile=/dev/null
        -o HostKeyAlgorithms=ssh-ed25519 -o StrictHostKeyChecking=yes)
fi
port=$(python3 - <<'PY'
import socket
with socket.socket() as s:
    try:
        s.bind(("127.0.0.1",8787))
    except OSError:
        s.bind(("127.0.0.1",0))
    print(s.getsockname()[1])
PY
)
echo "Authenticate to SSH, then sign in on the web page. Leave this terminal open."
exec ssh "${options[@]}" -T -L "127.0.0.1:$port:127.0.0.1:8787" "$target" \
    "printf '%s\\n' 'Portal  http://127.0.0.1:$port/' 'Sign in and use Administration on your dashboard to manage the appliance. Ctrl+C closes this tunnel. It expires after four hours.' && exec sleep 14400"
