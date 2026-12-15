#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export SYSTEMD_PAGER=cat
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
. "$here/install.sh"
. "$here/lib/terminal.sh"
action=$1
shift
role=panel
version= package= digest= host= port= panel= password= enrollment= ca= pin= lang=
yes= skip= purge= panel_set= mirror= geoip= confirm= keep= backup_id= stage=arguments
set_language ""
trap 'echo "Deployment failed during $stage" >&2' ERR
die() { echo "$*" >&2; exit 1; }
while (($#)); do
  case "$1" in
    --role|--lang|--version|--package|--sha256|--host|--port|--panel|--download-source|--backup-id|--keep|--password-file|--enrollment-file|--ca-file|--pin)
      (($# >= 2)) || die "Missing value for $1"
      ;;&
    --role) role=$2; shift 2;;
    --lang) valid_language "$2" || die 'Use --lang en or --lang zh'; lang=$2; set_language "$lang"; shift 2;;
    --version) version=${2#v}; shift 2;;
    --package) package=$2; shift 2;;
    --sha256) digest=$2; shift 2;;
    --host) host=$2; shift 2;;
    --port) port=$2; shift 2;;
    --panel) panel=${2%/}; panel_set=1; shift 2;;
    --clear-panel) panel=; panel_set=1; shift;;
    --download-source) mirror=${2%/}; shift 2;;
    --help|-h)
      heading "Network Monitor · $action" "流量监控 · $action"
      echo '  --role panel|agent  --lang en|zh  --yes  --skip-deps'
      echo '  --host 127.0.0.1|::1|dual|dual-any|IP  --port PORT  --panel HTTPS_ORIGIN'
      echo '  --password-file FILE  --enrollment-file FILE  --ca-file FILE  --pin SHA256_PIN'
      echo '  --version VERSION  --package FILE  --sha256 TRUSTED_HASH'
      echo '  --download-source HTTPS_RELEASE_BASE --version VERSION --sha256 TRUSTED_HASH'
      exit 0;;
    --password-file) password=$2; shift 2;;
    --enrollment-file) enrollment=$2; shift 2;;
    --ca-file) ca=$2; shift 2;;
    --pin) pin=$2; shift 2;;
    --yes) yes=1; shift;;
    --skip-deps) skip=1; shift;;
    --geoip) geoip=1; shift;;
    --purge-data) purge=1; shift;;
    --confirm) confirm=1; shift;;
    --backup-id) backup_id=$2; shift 2;;
    --keep) keep=$2; shift 2;;
    *) die "Unknown option: $1";;
  esac
done
[[ $role == panel || $role == agent ]] || die 'Use --role panel or --role agent'
[[ ! $version ]] || valid_version "$version" || die 'Invalid version'
[[ ! $digest || $digest =~ ^[A-Fa-f0-9]{64}$ ]] || die 'Invalid SHA-256'
if [[ $mirror ]]; then
  [[ ! $package && $version && $mirror == https://* && $digest ]] ||
    die 'A mirror requires explicit --version and a trusted --sha256'
fi
interactive=
if ( : </dev/tty ) 2>/dev/null; then interactive=1; fi
[[ $EUID == 0 ]] || die 'Run with sudo or as root'
name=monitor-$role
bin=/usr/local/bin/$name
cfg=/etc/$name
data=/var/lib/$name
unit=/etc/systemd/system/$name.service
backup=$data-backups
legacy=/opt/$name
[[ -z $purge || $action == uninstall ]] || die '--purge-data requires uninstall'
[[ $(cat /proc/1/comm) == systemd ]] || die 'This OneFile installer requires systemd'
. /etc/os-release
case "$ID" in
  debian|ubuntu) manager=apt-get ;;
  rocky|almalinux|fedora|alinux) manager=dnf ;;
  *) die "Unsupported distribution: $ID";;
esac
case $(uname -m) in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) die 'Unsupported CPU';;
esac
command -v flock >/dev/null || die 'Install util-linux (flock)'
exec 8>"/run/lock/$name-install.lock"
flock -n 8 || die 'Another deployment is running'
for p in "$bin" "$cfg" "$data" "$backup" "$unit" "$cfg/credentials" "$cfg/binary-version" "$cfg/binary-build" "$data/captures"; do
  [[ ! -L $p ]] || die "Unexpected symlink: $p"
done
work=$(mktemp -d /var/tmp/monitor-install.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
current=
if [[ -f $cfg/binary-version && ( -e $bin || -e $unit ) ]]; then
  current=$(cat "$cfg/binary-version")
elif [[ -x $bin && -e $unit ]] && grep -Fxq "ExecStart=$bin" "$unit"; then
  current=$("$bin" --version | cut -d' ' -f2) || current=unknown
elif [[ -f $legacy/current/VERSION && -e $unit ]]; then
  current=$(cat "$legacy/current/VERSION")
fi
status() {
  echo "$name current=${current:-absent} platform=$ID/$arch"
  systemctl --no-pager show "$name" -p ActiveState -p MainPID -p UnitFileState -p Result || true
  if [[ -r $cfg/binary-build ]]; then printf 'Build %s\n' "$(cat "$cfg/binary-build")"; fi
  for tool in tshark dumpcap; do command -v "$tool" || echo "$tool unavailable"; done
  [[ ! -e $backup/binary-pending.json ]] || echo 'Recovery required'
}
ask() {
  [[ $yes ]] && return 0
  [[ $interactive ]] && ask_yes "$1" "$2"
}
case "$action" in
  install) [[ ! $current ]] || die "$(tr_text 'Already installed. Use update.sh or monitorctl update.' '已安装，请使用 update.sh 或 monitorctl update。')" ;;
  update|repair) [[ $current ]] || die "$(tr_text 'No installation found. Use install.sh first.' '未找到安装，请先执行 install.sh。')" ;;
esac
if [[ $action == status ]]; then status; exit 0; fi
if [[ $action == backups || $action == prune || $action == restore || $action == migrate ]]; then
  [[ -x $bin ]] || die 'Requires an installed OneFile executable'
  admin=(--manage "$action")
  [[ -z $backup_id ]] || admin+=(--backup-id "$backup_id")
  [[ -z $keep ]] || admin+=(--keep "$keep")
  [[ -z $confirm ]] || admin+=(--confirm)
  "$bin" "${admin[@]}"
  exit 0
fi
if [[ $action == recover ]]; then
  [[ -x $bin ]] || die 'Run the verified candidate executable --manage recover'
  "$bin" --manage recover
  exit 0
fi
[[ ! -e $backup/binary-pending.json && ! -e $legacy/pending.json ]] || die 'Recover pending upgrade first'
if [[ $action == uninstall ]]; then
  [[ ! $purge || $confirm ]] || die '--purge-data requires --confirm'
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
  if command -v tshark >/dev/null && { [[ $role == panel ]] || { command -v dumpcap && command -v setcap && command -v getcap && command -v ip; }; }; then return; fi
  if [[ -n $skip ]] || ! ask 'Install Wireshark system tools?' '安装 Wireshark 系统工具？'; then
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
  [[ -x $bin && ( $role == panel || $action == configure ) ]] || die 'Requires an installed binary'
  package=$bin
fi
if [[ $action == repair && -z $version ]]; then version=$current; fi
stage=download
if [[ ! $package ]]; then
  [[ $version ]] || version=$(latest_version) || die 'Cannot resolve the latest GitHub Release'
  asset="$name-linux-$arch"
  package="$work/$asset"
  if [[ $mirror ]]; then
    "${github_curl[@]}" "$mirror/download/v$version/$asset" -o "$package"
  else
    fetch_binary "$version" "$asset" "$package" || die "Cannot download $asset from GitHub v$version"
  fi
fi
if [[ $action == configure || $action == password ]]; then
  candidate=$bin
else
  install -m 0700 -- "$package" "$work/verified"
  candidate=$work/verified
  if [[ $digest ]]; then
    [[ $(sha256sum "$candidate" | cut -d' ' -f1) == "${digest,,}" ]] || die 'SHA-256 mismatch'
  fi
fi
label=$("$candidate" --version)
[[ $label =~ ^$name\ ([0-9]+\.[0-9]+\.[0-9]+)$ ]] || die 'Wrong executable role'
target=${BASH_REMATCH[1]}
[[ ! $version || $version == "$target" ]] || die 'Version mismatch'
if [[ $role == panel && ( ! -e $cfg/panel.env || $action == configure ) && -z $yes && $interactive ]]; then
  heading 'Panel network settings' 'Panel 网络配置'
  if [[ ! $host ]]; then
    entry IPv4 '127.0.0.1 (loopback) or 0.0.0.0 (all interfaces)' '127.0.0.1（回环）或 0.0.0.0（所有接口）'
    entry IPv6 '::1 (loopback) or :: (all interfaces)' '::1（回环）或 ::（所有接口）'
    entry IPv4+IPv6 'dual (loopbacks) or dual-any (all interfaces)' 'dual（回环）或 dual-any（所有接口）'
    while :; do
      prompt host 'Listen address [127.0.0.1 or existing]: ' '监听地址 [127.0.0.1 或现有地址]：'
      [[ ! $host ]] || "$candidate" --manage validate --host "$host" || continue
      break
    done
  fi
  if [[ ! $port ]]; then
    while :; do
      prompt port 'Listen port [8765 or existing]: ' '监听端口 [8765 或现有端口]：'
      [[ ! $port ]] || "$candidate" --manage validate --port "$port" || continue
      break
    done
  fi
  if [[ ! $panel_set ]]; then
    previous_origin=$(sed -n 's/^PANEL_PUBLIC_URL=//p' "$cfg/panel.env" 2>/dev/null || true)
    while :; do
      prompt panel "Public HTTPS origin [${previous_origin:-disabled}] (blank to retain, - to clear): " \
        "公网 HTTPS 地址 [${previous_origin:-未设置}]（留空保留，- 清除）："
      if [[ $panel == - ]]; then panel=; panel_set=1; break; fi
      if [[ ! $panel ]]; then break; fi
      if "$candidate" --manage validate --panel "$panel"; then panel_set=1; break; fi
    done
  fi
fi
if [[ $role == panel && ( ! -e $cfg/panel.env || $action == password ) && ! $password ]]; then
  [[ ! $yes && $interactive ]] || die 'Supply --password-file'
  while :; do
    read -rs -p "$(tr_text 'Administrator password (12+ characters): ' '管理员密码（至少 12 个字符）：')" pw </dev/tty; echo
    read -rs -p "$(tr_text 'Confirm password: ' '再次输入密码：')" pw_confirm </dev/tty; echo
    if [[ $pw == "$pw_confirm" && ${#pw} -ge 12 && ${#pw} -le 1024 ]]; then break; fi
    tr_text 'Passwords must match and contain 12–1024 characters.' '请使用 12–1024 个字符，确保两次输入一致。'; echo
  done
  password=$work/password
  printf '%s' "$pw" > "$password"; unset pw pw_confirm
fi
if [[ $role == agent && $action == install && ! -e $cfg/agent.env ]]; then
  if [[ ! $yes && $interactive ]]; then
    if [[ ! $panel ]]; then
      prompt panel 'Panel HTTPS origin (HTTP for loopback): ' 'Panel HTTPS 地址（回环可用 HTTP）：'
      panel=${panel%/}
      panel_set=1
    fi
    if [[ ! $enrollment ]]; then
      read -rs -p "$(tr_text 'One-time enrollment token: ' '一次性注册凭据：')" token </dev/tty; echo
      enrollment=$work/token
      printf '%s' "$token" > "$enrollment"; unset token
    fi
  fi
  [[ $panel && $enrollment ]] || die 'New Agent requires --panel and --enrollment-file'
fi
stage=configuration-preflight
validate=(--manage validate)
[[ -z $host ]] || validate+=(--host "$host")
[[ -z $port ]] || validate+=(--port "$port")
[[ -z $password ]] || validate+=(--password-file "$password")
[[ -z $panel ]] || validate+=(--panel "$panel")
if [[ ${#validate[@]} -gt 2 ]]; then "$candidate" "${validate[@]}"; fi
if [[ $action == configure || $action == password ]]; then
  stage=configure
  light=(--manage configure)
  [[ -z $host ]] || light+=(--host "$host")
  [[ -z $port ]] || light+=(--port "$port")
  [[ -z $password ]] || light+=(--password-file "$password")
  [[ -z $panel && -z $panel_set ]] || light+=(--panel "$panel")
  [[ -z $ca ]] || light+=(--ca-file "$ca")
  "$bin" "${light[@]}"
  status
  exit 0
fi
if [[ $role == agent && -n $enrollment ]]; then
  stage=enrollment-preflight
  if [[ $pin ]]; then
    [[ ! $ca && $panel == https://* && $pin =~ ^sha256//[A-Za-z0-9+/]{43}=$ ]] ||
      die 'Certificate pin requires HTTPS and cannot be combined with --ca-file'
    ca=$work/ca.pem
    # Only the Panel CA endpoint uses the pinned key. Enrollment uses the CA.
    curl -q -fsS --proto '=https' --connect-timeout 12 --max-time 30 --insecure --pinnedpubkey "$pin" \
      "$panel/api/v1/releases/$target/panel-ca.pem" -o "$ca"
  fi
  preflight=(--manage preflight --panel "$panel")
  [[ -z $ca ]] || preflight+=(--ca-file "$ca")
  "$candidate" "${preflight[@]}"
fi
stage=register-monitorctl
control_dir=/usr/local/lib/monitor
control_bin=/usr/local/bin/monitorctl
if [[ -L $control_dir || -L $control_bin ]] ||
   { [[ -e $control_bin ]] && ! grep -Fxq '# Network Monitor management command' "$control_bin"; }; then
  die "A different installation owns $control_bin or $control_dir"
fi
[[ ! -L $control_dir/lib ]] || die "Unexpected symlink: $control_dir/lib"
control_files=(install.sh lib/terminal.sh lib/deploy.sh monitorctl)
if [[ $here == "$control_dir" ]]; then
  [[ -x $control_bin ]] || die "Missing $control_bin. Run update.sh from the tagged source."
else
  for file in "${control_files[@]}"; do
    [[ -f $here/$file ]] || die "Missing deployment source: $file"
  done
  install -d -o root -g root -m 0755 "$control_dir" "$control_dir/lib"
fi
register_monitorctl() (
  # Serialize registration when Panel and Agent deploy on the same host.
  exec 9>/run/lock/monitorctl-install.lock
  flock 9
  if [[ $here != "$control_dir" ]]; then
    local_temp=
    trap '[[ ! $local_temp ]] || rm -f -- "$local_temp"' EXIT
    for file in "${control_files[@]}"; do
      destination=$control_dir/$file
      mode=0644
      if [[ $file == monitorctl ]]; then destination=$control_bin; mode=0755; fi
      local_temp=$(mktemp "${destination}.XXXXXXXX")
      install -o root -g root -m "$mode" "$here/$file" "$local_temp"
      mv -fT -- "$local_temp" "$destination"
      local_temp=
    done
  fi
  [[ ! $lang ]] || save_language
)
stage=dependencies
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
  probe=$(runuser -u "$name" -- mktemp "$data/captures/.probe.XXXXXXXX")
  probe_dumpcap() {
    systemd-run --quiet --wait --pipe --collect -p "User=$name" -p "Group=$name" -p SupplementaryGroups=wireshark \
      -p 'CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN' "$tool" -q -i lo -a duration:1 -f 'udp and port 9' -w "$probe"
  }
  if ! probe_dumpcap; then
    existing_caps=$(getcap "$tool")
    owner=$(stat -c '%U:%G:%a' "$tool")
    [[ -z $existing_caps && ( $owner == root:root:755 || $owner == root:wireshark:750 || $owner == root:wireshark:754 ) ]] ||
      die 'Existing dumpcap permission or capabilities require review'
    chown root:wireshark "$tool"; chmod 0750 "$tool"; setcap cap_net_raw,cap_net_admin=eip "$tool"
    probe_dumpcap || die 'dumpcap permission probe failed'
  fi
  runuser -u "$name" -- env HOME="$data" XDG_CONFIG_HOME="$data/.config" tshark -n -r "$probe" -T fields -e frame.number >/dev/null || die 'TShark cannot read service files'
  rm -f -- "$probe"
  sed -i '/^\[Service\]/a SupplementaryGroups=wireshark\nCapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN' "$work/service"
else
  sed -i '/^\[Service\]/a NoNewPrivileges=true\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nRestrictSUIDSGID=true\nLockPersonality=true\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' "$work/service"
fi
if [[ $manager == dnf ]]; then sed -i '/^\[Service\]/a Environment=MONITOR_STREAM_ZSTD=1' "$work/service"; fi
args=(--manage install --unit "$work/service")
[[ -z $host ]] || args+=(--host "$host")
[[ -z $port ]] || args+=(--port "$port")
[[ -z $password ]] || args+=(--password-file "$password")
[[ -z $enrollment ]] || args+=(--enrollment-file "$enrollment")
[[ -z $panel && -z $panel_set ]] || args+=(--panel "$panel")
[[ -z $ca ]] || args+=(--ca-file "$ca")
printf 'Deployment %s %s %s/%s\n' "$name" "$target" "$ID" "$arch"
stage=switch-and-readiness
"$candidate" "${args[@]}"
stage=register-monitorctl
register_monitorctl
current_install=$current
current=$target
status
if [[ $role == panel ]]; then
  host=$(sed -n 's/^MONITOR_HOST=//p' "$cfg/panel.env")
  port=$(sed -n 's/^MONITOR_PORT=//p' "$cfg/panel.env")
  case "$host" in
    dual|dual-any) echo "Panel (IPv6): http://[::1]:${port:-8765}"; host=127.0.0.1 ;;
    0.0.0.0) host=127.0.0.1 ;;
    ::) host='[::1]' ;;
    *:*) host="[$host]" ;;
  esac
  echo "Panel: http://${host:-127.0.0.1}:${port:-8765}"
  tr_text 'Generate an Agent command under Nodes in the Panel.' '在 Panel 的节点管理中生成 Agent 安装命令。'; echo
  if [[ $geoip || ( ! $current_install && ! $yes ) ]] && { [[ $geoip ]] || ask 'Download optional DB-IP Lite databases (CC BY 4.0)?' '下载可选的 DB-IP Lite 数据库（CC BY 4.0）？'; }; then
    for kind in country asn; do
      runuser -u "$name" -- env MONITOR_DATA_DIR="$data" "$bin" --geoip "$kind" ||
        echo "Optional DB-IP $kind update failed. Retry from Panel runtime settings." >&2
    done
  fi
fi
