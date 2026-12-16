#!/usr/bin/env bash
# Build on a native Ubuntu runner using a glibc baseline shared by supported hosts.
set -Eeuo pipefail
role=$1
case "$role" in agent|panel) ;; *) exit 2 ;; esac
case "$(uname -m)" in x86_64|aarch64) arch=$(uname -m) ;; *) exit 2 ;; esac
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
version_id=${GITHUB_SHA:-$(git -C "$repo" rev-parse HEAD)}

docker run --rm --user "$(id -u):$(id -g)" --env MONITOR_BUILD_ID="$version_id" \
  -v "$repo:/source" -w /source "quay.io/pypa/manylinux_2_28_$arch" bash -euc '
    env_dir=$(mktemp -d)
    export PYINSTALLER_CONFIG_DIR="$env_dir/cache"
    /opt/python/cp312-cp312/bin/python -m venv "$env_dir"
    "$env_dir/bin/python" -m pip install --no-cache-dir -r requirements.txt pyinstaller==6.19.0
    "$env_dir/bin/python" scripts/build-onefile.py "$1"
  ' _ "$role"
