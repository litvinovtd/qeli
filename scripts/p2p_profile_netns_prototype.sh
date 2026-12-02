#!/usr/bin/env bash
# Lab only: the existing supervisor owns all nested namespaces and mounts.
set -euo pipefail
DIR=$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")
source "$DIR/roaming_netns_isolation.sh"
roaming_netns_isolate "${BASH_SOURCE[0]}" "$@"
exec python3 -B "$DIR/p2p_profile_netns_prototype.py" "$@"
