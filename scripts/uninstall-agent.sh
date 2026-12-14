#!/usr/bin/env bash
set -Eeuo pipefail
[[ $EUID == 0 ]] || { echo 'Run with sudo or as root.' >&2; exit 1; }
[[ $# == 0 || ($# == 1 && $1 == --purge-data) ]] || { echo 'Usage: uninstall-agent.sh [--purge-data]' >&2; exit 2; }
case "$(basename "$0")" in
  uninstall-agent.sh) ROLE=agent ;;
  uninstall-panel.sh) ROLE=panel ;;
  *) exit 2 ;;
esac
exec 8>"/run/lock/monitor-$ROLE-install.lock"
flock -n 8 || { echo 'Installation or removal already in progress.' >&2; exit 1; }
[[ ! -e /opt/monitor-$ROLE/pending.json ]] || { echo 'Recover pending upgrade before removal.' >&2; exit 1; }
if [[ -f /etc/alpine-release ]]; then
  if [[ -f /etc/init.d/monitor-$ROLE ]]; then
    rc-service "monitor-$ROLE" stop
    rc-update del "monitor-$ROLE" default
    rm -f -- "/etc/init.d/monitor-$ROLE"
  fi
elif [[ -f /etc/systemd/system/monitor-$ROLE.service ]]; then
  systemctl disable --now "monitor-$ROLE.service"
  rm -f -- /etc/systemd/system/monitor-$ROLE.service
  systemctl daemon-reload
fi
for PROFILE in /etc/apparmor.d/tshark /etc/apparmor.d/usr.bin.tshark; do
  LOCAL_NAME=$(basename "$PROFILE")
  if [[ -f /etc/apparmor.d/local/$LOCAL_NAME ]]; then
    sed -i "\|^include if exists <local/monitor-$ROLE-tshark>$|d" "/etc/apparmor.d/local/$LOCAL_NAME"
  fi
done
rm -f -- /etc/apparmor.d/local/monitor-$ROLE-tshark
for PROFILE in /etc/apparmor.d/tshark /etc/apparmor.d/usr.bin.tshark; do
  if [[ -f $PROFILE ]] && command -v apparmor_parser >/dev/null; then apparmor_parser -r "$PROFILE"; fi
done
# Only fixed application paths are removed; shared Wireshark dependencies stay.
rm -rf -- "/opt/monitor-$ROLE"
if [[ ${1:-} == --purge-data ]]; then
  [[ $(readlink -m /var/lib/monitor-$ROLE) == /var/lib/monitor-$ROLE && ! -L /var/lib/monitor-$ROLE ]] || { echo 'Unexpected data path; refusing purge.' >&2; exit 1; }
  rm -rf -- "/var/lib/monitor-$ROLE" "/etc/monitor-$ROLE"
  echo "Removed $ROLE data and configuration. Separate recovery backups retained."
else
  echo "Removed $ROLE application. Data and configuration retained."
fi
