#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
if [[ -f $source_dir/install.sh ]]; then
  . "$source_dir/install.sh"
  deploy_entry update "$@"
  exit
fi

version=
args=("$@")
while (($#)); do
  case "$1" in
    --version)
      (($# > 1)) || { echo 'Missing value for --version' >&2; exit 2; }
      version=${2#v}; shift ;;
    --help|-h) echo 'Usage: update.sh --version VERSION [--role panel|agent] [--lang en|zh]'; exit ;;
  esac
  shift
done
[[ $EUID == 0 ]] || { echo 'Run with sudo or as root' >&2; exit 1; }
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo 'A standalone update.sh needs --version VERSION. Use monitorctl update for the latest stable release.' >&2
  exit 2
}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
repo=Isga1/network-traffic-monitor
curl -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 12 --max-time 120 --retry 3 \
  "https://raw.githubusercontent.com/$repo/v$version/scripts/install.sh" -o "$work/install.sh" ||
  { command -v gh >/dev/null && gh api --hostname github.com -H 'Accept: application/vnd.github.raw+json' \
      "repos/$repo/contents/scripts/install.sh?ref=v$version" > "$work/install.sh"; }
. "$work/install.sh"
deploy_entry update "${args[@]}"
