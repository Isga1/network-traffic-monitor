#!/usr/bin/env bash
# Standalone installer. The Panel build renders a version-bound Agent bootstrap.
set -Eeuo pipefail
umask 077
export SYSTEMD_PAGER=cat
role=panel
bound=
repo=https://github.com/Isga1/network-traffic-monitor/releases
action= version= package= digest= host= port= panel= password= token= enrollment= ca= pin= amd64= arm64=
yes= skip= purge=
die() { echo "$*" >&2; exit 1; }
while (($#)); do
  case "$1" in
    --version) version=${2#v}; shift 2;;
    --package) package=$2; shift 2;;
    --sha256) digest=$2; shift 2;;
    --amd64-sha256) amd64=$2; shift 2;;
    --arm64-sha256) arm64=$2; shift 2;;
    --host) host=$2; shift 2;;
    --port) port=$2; shift 2;;
    --panel) panel=${2%/}; shift 2;;
    --password-file) password=$2; shift 2;;
    --enrollment) token=$2; shift 2;;
    --enrollment-file) enrollment=$2; shift 2;;
    --ca-file) ca=$2; shift 2;;
    --pin) pin=$2; shift 2;;
    --yes) yes=1; shift;;
    --skip-deps) skip=1; shift;;
    --purge-data) purge=1; shift;;
    --install|--upgrade|--repair|--configure|--password|--deps|--status|--recover|--uninstall)
      [[ -z $action ]] || die 'Specify one action'; action=${1#--}; shift;;
    *) die "Unknown option: $1";;
  esac
done
[[ $EUID == 0 ]] || die 'Run with sudo or as root'
name=monitor-$role
bin=/usr/local/bin/$name
cfg=/etc/$name
data=/var/lib/$name
unit=/etc/systemd/system/$name.service
backup=$data-backups
legacy=/opt/$name
[[ -z $purge || $action == uninstall ]] || die '--purge-data requires --uninstall'
[[ $(cat /proc/1/comm) == systemd ]] || die 'This OneFile installer requires systemd'
. /etc/os-release
case "$ID" in
  debian|ubuntu) manager=apt-get ;;
  rocky|almalinux|fedora|alinux) manager=dnf ;;
  *) die "Unsupported distribution: $ID";;
esac
case $(uname -m) in
  x86_64) arch=amd64; selected=$amd64 ;;
  aarch64) arch=arm64; selected=$arm64 ;;
  *) die 'Unsupported CPU';;
esac
command -v flock >/dev/null || die 'Install util-linux (flock)'
exec 8>"/run/lock/$name-install.lock"
flock -n 8 || die 'Another deployment is running'
for p in "$bin" "$cfg" "$data" "$backup" "$unit" "$cfg/credentials" "$cfg/binary-version" "$data/captures"; do
  [[ ! -L $p ]] || die "Unexpected symlink: $p"
done
work=$(mktemp -d /var/tmp/monitor-install.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
curl_cmd=(curl -fsSL --connect-timeout 12 --max-time 240 --retry 3 --retry-delay 2)
latest() {
  local url
  url=$("${curl_cmd[@]}" -I -o /dev/null -w '%{url_effective}' "$repo/latest") || return 1
  [[ $url =~ /tag/v([0-9]+\.[0-9]+\.[0-9]+)$ ]] || return 1
  echo "${BASH_REMATCH[1]}"
}
current=
if [[ -f $cfg/binary-version && ( -e $bin || -e $unit ) ]]; then
  current=$(cat "$cfg/binary-version")
elif [[ -x $bin ]]; then
  current=$("$bin" --version | cut -d' ' -f2) || current=unknown
elif [[ -f $legacy/current/VERSION && -e $unit ]]; then
  current=$(cat "$legacy/current/VERSION")
fi
status() {
  echo "$name current=${current:-absent} latest=${newest:-unknown} platform=$ID/$arch"
  systemctl --no-pager show "$name" -p ActiveState -p MainPID -p UnitFileState -p Result || true
  for tool in tshark dumpcap; do command -v "$tool" || echo "$tool unavailable"; done
  [[ ! -e $backup/binary-pending.json ]] || echo 'Recovery required'
}
ask() {
  [[ -n $yes ]] && return 0
  local answer
  read -r -p "$1 [y/N] " answer </dev/tty || return 1
  [[ $answer == [Yy] || $answer == yes ]]
}
if [[ -n $current ]]; then
  newest=$bound
  if [[ $role == panel && -z $package && ( -z $action || $action == status || $action == upgrade ) ]]; then
    newest=$(latest || echo unavailable)
  fi
  status
  if [[ -z $action && -z $version && -z $package && -z $yes ]]; then
    echo '1 Upgrade  2 Specified version  3 Repair  4 Configure  5 Password  6 Dependencies  7 Status  8 Recover  9 Uninstall'
    read -r -p 'Action: ' choice </dev/tty
    case $choice in
      1) action=upgrade;;
      2) read -r -p 'Version: ' version </dev/tty; version=${version#v}; action=install;;
      3) action=repair;; 4) action=configure;; 5) action=password;; 6) action=deps;;
      7) exit 0;; 8) action=recover;; 9) ask 'Uninstall and retain data?' || exit 0; action=uninstall;;
      *) exit 2;;
    esac
  fi
fi
if [[ $action == status ]]; then [[ -n $current ]] || status; exit 0; fi
if [[ $action == recover ]]; then
  [[ -x $bin ]] || die 'Run the verified candidate executable --manage recover'
  "$bin" --manage recover
  exit 0
fi
[[ ! -e $backup/binary-pending.json && ! -e $legacy/pending.json ]] || die 'Recover pending upgrade first'
if [[ $action == uninstall ]]; then
  [[ -f $cfg/binary-version || -e $unit ]] || die 'No managed binary installation'
  if [[ -e $unit ]]; then
    grep -Fxq "ExecStart=$bin" "$unit" || die 'Use the original installer for a source installation'
    systemctl disable --now "$name"
    rm -f -- "$unit"
    systemctl daemon-reload
  fi
  rm -f -- "$bin"
  if [[ $purge ]]; then
    [[ $(realpath -m "$data") == "$data" && $(realpath -m "$cfg") == "$cfg" ]] || die 'Unexpected path'
    rm -rf --one-file-system -- "$cfg" "$data"
  fi
  echo 'Removed executable. Independent backups and system dependencies retained.'
  exit 0
fi
deps() {
  if command -v tshark >/dev/null && { [[ $role == panel ]] || { command -v dumpcap && command -v setcap && command -v ip; }; }; then return; fi
  if [[ -n $skip ]] || ! ask 'Install Wireshark system tools?'; then
    [[ $role == panel ]] || die 'Agent requires TShark, dumpcap, ip and setcap'
    return
  fi
  if [[ $manager == apt-get ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq --no-install-recommends tshark libcap2-bin iproute2
  else
    dnf -y install wireshark-cli libcap iproute
  fi
}
if [[ $action == deps ]]; then deps; exit 0; fi
if [[ $action == configure || $action == password ]]; then
  [[ $role == panel && -x $bin ]] || die 'Requires an installed Panel binary'
  package=$bin; digest=$(sha256sum "$bin" | cut -d' ' -f1)
fi
if [[ $action == repair && -z $version ]]; then version=$current; fi
if [[ -z $package ]]; then
  if [[ $role == panel ]]; then
    version=${version:-${newest:-$(latest)}} || die 'Cannot resolve the latest stable release'
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'Invalid version'
    base="$repo/download/v$version"
    "${curl_cmd[@]}" "$base/$name-linux-$arch.sha256" -o "$work/sha256"
    read -r expected _ < "$work/sha256"
    [[ -z $digest || ${digest,,} == ${expected,,} ]] || die 'Release checksum differs from supplied SHA-256'
    digest=$expected
  else
    [[ -n $panel && -n $bound ]] || die 'Panel URL required'
    [[ $panel == https://* || $panel =~ ^http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?$ ]] || die 'HTTPS required'
    base="$panel/api/v1/releases/$bound"
    version=$bound
    digest=$selected
    if [[ -n $pin ]]; then
      [[ $pin =~ ^sha256//[A-Za-z0-9+/]{43}=$ ]] || die 'Invalid certificate pin'
      ca=$work/ca.pem
      "${curl_cmd[@]}" --insecure --pinnedpubkey "$pin" "$base/panel-ca.pem" -o "$ca"
      curl_cmd+=(--pinnedpubkey "$pin")
    fi
    if [[ -n $ca ]]; then curl_cmd+=(--cacert "$ca"); fi
  fi
  package="$work/$name"
  "${curl_cmd[@]}" "$base/$name-linux-$arch" -o "$package"
fi
[[ $digest =~ ^[a-fA-F0-9]{64}$ && $(sha256sum "$package" | cut -d' ' -f1) == ${digest,,} ]] || die 'SHA-256 mismatch'
install -m 0700 "$package" "$work/verified"
candidate=$work/verified
[[ $(sha256sum "$candidate" | cut -d' ' -f1) == ${digest,,} ]] || die 'File changed'
label=$("$candidate" --version)
[[ $label =~ ^$name\ ([0-9]+\.[0-9]+\.[0-9]+)$ ]] || die 'Wrong executable role'
target=${BASH_REMATCH[1]}
[[ -z $version || $version == "$target" ]] || die 'Version mismatch'
[[ -z $bound || $bound == "$target" ]] || die 'Panel/Agent version mismatch'
if [[ $role == panel && ( ! -e $cfg/panel.env || $action == configure ) && -z $yes ]]; then
  if [[ -z $host ]]; then read -r -p 'Listen address [127.0.0.1]: ' host </dev/tty; fi
  if [[ -z $port ]]; then read -r -p 'Listen port [8765]: ' port </dev/tty; fi
  if [[ -z $panel ]]; then read -r -p 'Public HTTPS origin: ' panel </dev/tty; fi
fi
if [[ $role == panel && ( ! -e $cfg/panel.env || $action == password ) && -z $password ]]; then
  [[ -z $yes ]] || die 'Supply --password-file'
  read -rs -p 'Administrator password (12+ characters): ' pw </dev/tty; echo
  read -rs -p 'Confirm password: ' confirm </dev/tty; echo
  [[ $pw == "$confirm" ]] || die 'Passwords do not match'
  password=$work/password
  printf '%s' "$pw" > "$password"; unset pw confirm
fi
if [[ -n $token ]]; then
  enrollment=$work/enroll
  printf '%s' "$token" > "$enrollment"; unset token
fi
deps
id "$name" >/dev/null 2>&1 || useradd --system --user-group --home-dir "$data" --shell /usr/sbin/nologin "$name"
[[ $(id -u "$name") != 0 && $(id -g "$name") != 0 ]] || die 'Dedicated non-root account required'
install -d -m 0755 /usr/local/bin
install -d -o "$name" -g "$name" -m 0700 "$data" "$data/captures"
install -d -o root -g "$name" -m 0750 "$cfg" "$cfg/credentials"
if [[ $role == agent ]]; then chmod 0700 "$cfg/credentials"; fi
cat > "$work/service" <<EOF
[Unit]
Description=Network monitor $role
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=$name
Group=$name
EnvironmentFile=$cfg/$role.env
EnvironmentFile=-$cfg/credentials/token.env
RuntimeDirectory=$name
Environment=MONITOR_READY_DIR=/run/$name
WorkingDirectory=$data
ExecStart=$bin
Restart=on-failure
RestartSec=5
TimeoutStopSec=360
KillMode=mixed
UMask=0077
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$data
[Install]
WantedBy=multi-user.target
EOF
if [[ $role == agent ]]; then
  tool=$(command -v dumpcap)
  getent group wireshark >/dev/null || groupadd --system wireshark
  usermod -aG wireshark "$name"
  chown root:wireshark "$tool"; chmod 0750 "$tool"; setcap cap_net_raw,cap_net_admin=eip "$tool"
  probe=$(runuser -u "$name" -- mktemp "$data/captures/.probe.XXXXXXXX")
  systemd-run --quiet --wait --pipe --collect -p "User=$name" -p "Group=$name" -p SupplementaryGroups=wireshark \
    -p 'CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN' "$tool" -q -i lo -a duration:1 -f 'udp and port 9' -w "$probe" || die 'dumpcap permission probe failed'
  runuser -u "$name" -- tshark -n -r "$probe" -T fields -e frame.number >/dev/null || die 'TShark cannot read service files'
  rm -f -- "$probe"
  sed -i '/^\[Service\]/a SupplementaryGroups=wireshark\nCapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN' "$work/service"
else
  sed -i '/^\[Service\]/a NoNewPrivileges=true\nCapabilityBoundingSet=\nRestrictSUIDSGID=true\nLockPersonality=true\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' "$work/service"
fi
if [[ $manager == dnf ]]; then sed -i '/^\[Service\]/a Environment=MONITOR_STREAM_ZSTD=1' "$work/service"; fi
args=(--manage install --unit "$work/service")
[[ -z $host ]] || args+=(--host "$host")
[[ -z $port ]] || args+=(--port "$port")
[[ -z $password ]] || args+=(--password-file "$password")
[[ -z $enrollment ]] || args+=(--enrollment-file "$enrollment")
[[ -z $panel ]] || args+=(--panel "$panel")
[[ -z $ca ]] || args+=(--ca-file "$ca")
"$candidate" "${args[@]}"
current=$target
status
if [[ $role == panel ]]; then
  host=$(sed -n 's/^MONITOR_HOST=//p' "$cfg/panel.env")
  port=$(sed -n 's/^MONITOR_PORT=//p' "$cfg/panel.env")
  [[ $host != *:* ]] || host="[$host]"
  echo "Panel: http://${host:-127.0.0.1}:${port:-8765}"
fi
