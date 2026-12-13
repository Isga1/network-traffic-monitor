#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
PANEL= PIN= SHA= ENROLLMENT= UPGRADE=
while (($#)); do
  case "$1" in
    --panel) PANEL=$2; shift 2;;
    --pin) PIN=$2; shift 2;;
    --sha256) SHA=$2; shift 2;;
    --enrollment) ENROLLMENT=$2; shift 2;;
    --upgrade) UPGRADE=1; shift;;
    *) echo 'Unknown bootstrap option' >&2; exit 2;;
  esac
done
[[ $EUID == 0 && $SHA =~ ^[a-fA-F0-9]{64}$ ]] || { echo 'Run the complete Panel command with sudo.' >&2; exit 1; }
[[ $PANEL =~ ^https://[^/]+$ || $PANEL =~ ^http://(127\.0\.0\.1|localhost):[0-9]+$ ]] || { echo 'Panel must use HTTPS.' >&2; exit 1; }
W=$(mktemp -d /var/tmp/monitor-bootstrap.XXXXXX)
trap 'rm -rf -- "$W"' EXIT
CURL=(curl --fail --silent --show-error --connect-timeout 15 --max-time 180)
CA=()
if [[ -n $PIN ]]; then
  [[ $PIN =~ ^sha256//[A-Za-z0-9+/]{43}=$ ]] || { echo 'Invalid TLS public key pin.' >&2; exit 1; }
  "${CURL[@]}" --insecure --pinnedpubkey "$PIN" "$PANEL/api/v1/releases/@VERSION@/panel-ca.pem" -o "$W/panel-ca.pem"
  CA=(--ca-file "$W/panel-ca.pem")
  CURL+=(--cacert "$W/panel-ca.pem" --pinnedpubkey "$PIN")
fi
"${CURL[@]}" "$PANEL/api/v1/releases/@VERSION@/monitor-agent-@VERSION@.tar.gz" -o "$W/agent.tar.gz"
printf '%s  %s\n' "$SHA" "$W/agent.tar.gz" | sha256sum -c - >/dev/null
# Only extract the verified installer here. It verifies and extracts the whole archive.
tar -xzf "$W/agent.tar.gz" -C "$W" scripts/install-agent.sh
ARGS=(--package "$W/agent.tar.gz" --sha256 "$SHA" --panel "$PANEL" "${CA[@]}")
if [[ -n $UPGRADE ]]; then ARGS+=(--upgrade); else
  printf '%s' "$ENROLLMENT" > "$W/enrollment"
  unset ENROLLMENT
  ARGS+=(--enrollment-file "$W/enrollment")
fi
bash "$W/scripts/install-agent.sh" "${ARGS[@]}"
