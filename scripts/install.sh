#!/usr/bin/env bash
# Standalone bootstrap. It retrieves its helpers from the same GitHub tag.
repository=Isga1/network-traffic-monitor
release_base="https://github.com/$repository/releases"
github_curl=(curl -q --user-agent NetworkTrafficMonitor-Installer -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 12 --max-time 240 --retry 3 --retry-delay 2)
valid_version() { [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; }

latest_version() {
  local url tag
  if url=$("${github_curl[@]}" -I -o /dev/null -w '%{url_effective}' "$release_base/latest") &&
     [[ $url == "$release_base/tag/v"* ]] && valid_version "${url#"$release_base/tag/v"}"; then
    printf '%s\n' "${url#"$release_base/tag/v"}"
    return
  fi
  command -v gh >/dev/null || return 1
  tag=$(gh release view --repo "github.com/$repository" --json tagName --jq .tagName) || return 1
  [[ $tag == v* ]] && valid_version "${tag#v}" || return 1
  printf '%s\n' "${tag#v}"
}

fetch_source() {
  local version=$1 path=$2 output=$3
  "${github_curl[@]}" "https://raw.githubusercontent.com/$repository/v$version/scripts/$path" -o "$output" ||
    { command -v gh >/dev/null && gh api --hostname github.com -H 'Accept: application/vnd.github.raw+json' \
        "repos/$repository/contents/scripts/$path?ref=v$version" > "$output"; }
}

fetch_binary() {
  local version=$1 asset=$2 output=$3
  "${github_curl[@]}" "$release_base/download/v$version/$asset" -o "$output" ||
    { command -v gh >/dev/null && gh release download "v$version" --repo "github.com/$repository" \
        --pattern "$asset" --output "$output" --clobber; }
}

deploy_entry() (
  set -Eeuo pipefail
  umask 077
  local action=$1
  shift
  local source_dir version= package= arg next= help= temp file
  source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
  for arg in "$@"; do
    case "$next:$arg" in
      version:*) version=${arg#v}; next= ;;
      package:*) package=$arg; next= ;;
      :--version) next=version ;;
      :--package) next=package ;;
      :--help|:-h) help=1 ;;
    esac
  done
  [[ ! $next ]] || { echo "Missing value for --$next" >&2; return 2; }

  if [[ -f $source_dir/lib/deploy.sh &&
        ( $source_dir != /usr/local/lib/monitor || $action != update || $package || $help ) ]]; then
    exec bash "$source_dir/lib/deploy.sh" "$action" "$@"
  fi
  if [[ $help ]]; then
    printf '%s\n' 'Use the tagged source for the full option list.' \
      "Usage: $action.sh [--role panel|agent] [--version VERSION] [--lang en|zh]"
    return
  fi
  [[ $EUID == 0 ]] || { echo 'Run with sudo or as root' >&2; return 1; }
  [[ $version ]] || version=$(latest_version) || {
    echo 'Cannot resolve the latest GitHub Release. Authenticate gh for sudo or use the tagged source and --package.' >&2
    return 1
  }
  valid_version "$version" || { echo 'Invalid release version' >&2; return 2; }
  temp=$(mktemp -d)
  trap 'rm -rf -- "$temp"' EXIT
  mkdir "$temp/lib"
  for file in install.sh monitorctl lib/terminal.sh lib/deploy.sh; do
    fetch_source "$version" "$file" "$temp/$file" || {
      echo "Cannot download tagged deployment source ($file) from GitHub v$version." >&2
      return 1
    }
  done
  bash "$temp/lib/deploy.sh" "$action" --version "$version" "$@"
)

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  deploy_entry install "$@"
fi
