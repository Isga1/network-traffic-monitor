#!/usr/bin/env bash
set -Eeuo pipefail
[[ $EUID == 0 ]] || { echo 'Run with sudo or as root.' >&2; exit 1; }
[[ $# == 0 || ($# == 1 && $1 == --purge-data) ]] || { echo 'Usage: uninstall-agent.sh [--purge-data]' >&2; exit 2; }
systemctl disable --now monitor-agent.service 2>/dev/null || true
rm -f -- /etc/systemd/system/monitor-agent.service
systemctl daemon-reload
for PROFILE in /etc/apparmor.d/tshark /etc/apparmor.d/usr.bin.tshark; do
  LOCAL_NAME=$(basename "$PROFILE")
  if [[ -f /etc/apparmor.d/local/$LOCAL_NAME ]]; then
    sed -i '\|^include if exists <local/monitor-agent-tshark>$|d' "/etc/apparmor.d/local/$LOCAL_NAME"
  fi
done
rm -f -- /etc/apparmor.d/local/monitor-agent-tshark
for PROFILE in /etc/apparmor.d/tshark /etc/apparmor.d/usr.bin.tshark; do
  if [[ -f $PROFILE ]] && command -v apparmor_parser >/dev/null; then apparmor_parser -r "$PROFILE"; fi
done
# Only fixed application paths are removed; shared Wireshark dependencies stay.
rm -rf -- /opt/monitor-agent /etc/monitor-agent
if [[ ${1:-} == --purge-data ]]; then
  [[ $(readlink -m /var/lib/monitor-agent) == /var/lib/monitor-agent && ! -L /var/lib/monitor-agent ]] || { echo 'Unexpected data path; refusing purge.' >&2; exit 1; }
  rm -rf -- /var/lib/monitor-agent
  echo 'Agent uninstalled; data explicitly purged.'
else
  echo 'Agent uninstalled; /var/lib/monitor-agent retained with its restricted service account.'
fi
