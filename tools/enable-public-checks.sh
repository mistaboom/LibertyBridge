#!/bin/bash
# Install executable launchers for this checkout, even on non-POSIX filesystems.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
dir=$(realpath .githooks)
if [[ ! -x $dir/pre-push || ! -x $dir/pre-commit ]]; then
    dir=${XDG_DATA_HOME:-$HOME/.local/share}/libertybridge/hooks
    install -d -m 0700 "$dir"
    install -m 0700 .githooks/pre-commit .githooks/pre-push "$dir/"
fi
current=$(git config --get core.hooksPath || true)
if [[ -n $current && $current != "$dir" ]]; then
    echo 'Existing hooks configured. Chain the LibertyBridge checks from your own hooks.' >&2
    exit 1
fi
if [[ -z $current && ( -x .git/hooks/pre-commit || -x .git/hooks/pre-push ) ]]; then
    echo 'Existing hooks found. Chain the LibertyBridge checks from your own hooks.' >&2
    exit 1
fi
git config --local core.hooksPath "$dir"
git hook run pre-commit
