#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export DEBIAN_FRONTEND=noninteractive
REMOVE= PURGE= ROLE=agent PASSWORD_FILE= PACKAGE= SHA= PANEL= ADVERTISE= TOKEN_FILE= CA_FILE= UPGRADE=
while (($#)); do
  case "$1" in
    --uninstall) REMOVE=1; shift;;
    --purge-data) PURGE=1; shift;;
    --role) ROLE=$2; shift 2;;
    --password-file) PASSWORD_FILE=$2; shift 2;;
    --package) PACKAGE=$2; shift 2;;
    --sha256) SHA=$2; shift 2;;
    --panel) PANEL=$2; shift 2;;
    --advertise) ADVERTISE=$2; shift 2;;
    --enrollment-file) TOKEN_FILE=$2; shift 2;;
    --ca-file) CA_FILE=$2; shift 2;;
    --upgrade) UPGRADE=1; shift;;
    *) echo "Unknown option: $1" >&2; exit 2;;
  esac
done
fail() { echo "Installation failed: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail 'Run with sudo or as root.'
[[ $ROLE == agent || $ROLE == panel ]] || fail 'Unknown role'
SERVICE_NAME=monitor-$ROLE
APP=/opt/$SERVICE_NAME
CONFIG=/etc/$SERVICE_NAME
DATA=/var/lib/$SERVICE_NAME
ENVFILE=$CONFIG/$ROLE.env
RELEASE=$APP/releases/@VERSION@
if [[ -n $REMOVE ]]; then
  [[ ! -e $APP/uninstall-$ROLE.sh ]] || exec bash "$APP/uninstall-$ROLE.sh" ${PURGE:+--purge-data}
  [[ -z $PURGE ]] || fail 'Reinstall before purging a retained data directory.'
  exit 0
fi
[[ -z $PURGE ]] || fail '--purge-data requires --uninstall'
if [[ -f /etc/alpine-release ]]; then
  mkdir -p /run/lock
  command -v flock >/dev/null || apk add --no-cache flock
fi
exec 8>"/run/lock/$SERVICE_NAME-install.lock"
flock -n 8 || fail 'An installation is in progress'
[[ ! -f $APP/pending.json ]] || fail 'Interrupted upgrade. Recover before proceeding.'
[[ -f $PACKAGE && $SHA =~ ^[a-fA-F0-9]{64}$ ]] || fail 'Required: --package FILE --sha256 DIGEST'
. /etc/os-release
case "$ID:${VERSION_ID%%.*}" in
  ubuntu:22|ubuntu:24|ubuntu:26)
    [[ $VERSION_ID == *.04 ]] || fail "Unsupported Ubuntu release"
    family=apt ;;
  debian:12|debian:13) family=apt ;;
  rocky:9|almalinux:9|alinux:3) family=rpm; runtime=python3.11 ;;
  rocky:10|almalinux:10) family=rpm; runtime=python3.12 ;;
  alpine:3)
    [[ $VERSION_ID =~ ^3\.(22|23|24)\. ]] || fail "Expected Alpine 3.22 through 3.24"
    family=apk ;;
  fedora:4[2-5]) family=rpm; runtime=python3.13 ;;
  *) fail "Unsupported distribution: $ID $VERSION_ID";;
esac
case $(uname -m) in x86_64) ARCH=amd64 ;; aarch64) ARCH=arm64 ;; *) fail 'Unsupported architecture';; esac
if [[ $family == apk ]]; then
  [[ -e /run/openrc/softlevel ]] || fail 'OpenRC must be running.'
else
  [[ $(cat /proc/1/comm) == systemd ]] || fail 'systemd must run as PID 1.'
fi
if [[ -n $UPGRADE ]]; then
  [[ -f $ENVFILE && -L $APP/current ]] || fail 'No existing installation.'
elif [[ -f $ENVFILE ]]; then
  [[ ! -e $APP/current || $(readlink -f "$APP/current") == "$RELEASE" ]] || fail 'Use upgrade for existing installations.'
elif [[ $ROLE == agent ]]; then
  [[ -n $PANEL ]] || fail 'Missing --panel URL'
else
  [[ -f $PASSWORD_FILE && $(stat -c %a "$PASSWORD_FILE") == 600 && $(stat -c %u "$PASSWORD_FILE") == 0 ]] || fail 'Provide --password-file with root ownership and mode 0600'
fi
[[ $(sha256sum "$PACKAGE" | cut -d' ' -f1) == ${SHA,,} ]] || fail 'Package SHA-256 mismatch. Obtain the expected digest through a trusted channel.'
WORK=$(mktemp -d /var/tmp/monitor-agent-install.XXXXXX)
trap 'rm -rf -- "$WORK"' EXIT
if [[ $family == apk ]]; then
  apk add --no-cache python3 py3-pip py3-virtualenv tshark iproute2 libcap-utils shadow runuser coreutils diffutils ca-certificates gcc musl-dev python3-dev
elif [[ $family == rpm ]]; then
  pip_package=$runtime-pip
  if [[ $ID == fedora ]]; then pip_package=python3-pip; fi
  dnf install -y -q "$runtime" "$pip_package" diffutils wireshark-cli iproute libcap shadow-utils util-linux ca-certificates
  python3() { "/usr/bin/$runtime" "$@"; }
else
if [[ $ROLE == agent ]]; then echo 'wireshark-common wireshark-common/install-setuid boolean true' | debconf-set-selections; fi
apt-get update -qq
if [[ $ID == ubuntu ]] && ! apt-cache show tshark >/dev/null 2>&1; then
  [[ $(uname -m) == x86_64 ]] || fail "Enable universe on Ubuntu Ports first."
  # Minimal Ubuntu images may omit universe, which contains Wireshark.
  printf 'deb https://archive.ubuntu.com/ubuntu %s main universe\ndeb https://archive.ubuntu.com/ubuntu %s-updates main universe\ndeb https://security.ubuntu.com/ubuntu %s-security main universe\n' "$VERSION_CODENAME" "$VERSION_CODENAME" "$VERSION_CODENAME" >/etc/apt/sources.list.d/monitor-agent-universe.list
  apt-get update -qq
fi
apt-get install -y -qq python3 python3-venv python3-pip tshark iproute2 libcap2-bin ca-certificates >/dev/null
fi
python3 - "$PACKAGE" "$WORK" "$ROLE" "$ARCH" <<'PY'
import hashlib,json,sys,tarfile
from pathlib import Path
target=Path(sys.argv[2])
with tarfile.open(sys.argv[1]) as archive:
    for member in archive.getmembers():
        if not member.isfile() or not (target/member.name).resolve().is_relative_to(target):raise SystemExit('Unsafe package member')
        with archive.extractfile(member) as src:
            dest = target/member.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as output:
                import shutil
                shutil.copyfileobj(src,output)
manifest=json.loads((target/'MANIFEST.json').read_text())
if {str(p.relative_to(target).as_posix()) for p in target.rglob("*") if p.is_file()} != set(manifest["sha256"]) | {"MANIFEST.json"}:raise SystemExit("Incomplete manifest")
if manifest.get("architecture") not in ("any",sys.argv[4]):raise SystemExit("Incorrect package architecture")
if manifest.get("role") != sys.argv[3]:raise SystemExit("Incorrect package role")
if manifest['version']!='@VERSION@':raise SystemExit('Unsupported package version')
for name,digest in manifest['sha256'].items():
    if not (target/name).resolve().is_relative_to(target) or hashlib.sha256((target/name).read_bytes()).hexdigest()!=digest:raise SystemExit('Manifest mismatch')
PY
if [[ -e $RELEASE ]]; then
  if cmp -s "$WORK/MANIFEST.json" "$RELEASE/MANIFEST.json" && [[ $(readlink -f "$APP/current") == "$RELEASE" ]]; then
    if [[ $family == apk ]]; then
      rc-service "$SERVICE_NAME" status || rc-service "$SERVICE_NAME" start 8>&-
    else
      systemctl is-active --quiet "$SERVICE_NAME" || systemctl start "$SERVICE_NAME"
    fi
    python3 "$WORK/scripts/deployment.py" "$ROLE" health "$RELEASE"
    echo "$SERVICE_NAME @VERSION@ already installed"; exit 0
  fi
  cmp -s "$WORK/MANIFEST.json" "$RELEASE/MANIFEST.json" || fail 'Release directory already exists with different content; do not overwrite an immutable release.'
fi
id "$SERVICE_NAME" >/dev/null 2>&1 || useradd --system --user-group --home-dir "$DATA" --shell /usr/sbin/nologin "$SERVICE_NAME"
install -d -m 0755 "$APP" "$APP/releases"
install -d -o "$SERVICE_NAME" -g "$SERVICE_NAME" -m 0700 "$DATA" "$DATA/captures"
install -d -o root -g "$SERVICE_NAME" -m 0750 "$CONFIG"
install -m 0755 "$WORK/scripts/uninstall-agent.sh" "$APP/uninstall-$ROLE.sh"
install -m 0700 "$WORK/scripts/deployment.py" "$APP/deployment.py"
if [[ $ROLE == agent ]]; then
getent group wireshark >/dev/null || groupadd --system wireshark
usermod -a -G wireshark monitor-agent
chown root:wireshark /usr/bin/dumpcap
chmod 0750 /usr/bin/dumpcap
setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap
install -d -o root -g root -m 0700 /etc/monitor-agent/credentials
else
  install -d -o root -g monitor-panel -m 0750 "$CONFIG/credentials"
fi
# Ubuntu may confine TShark with AppArmor. Extend its site-local include only
# for service-owned capture files; keep the distribution profile enforcing.
for PROFILE in /etc/apparmor.d/tshark /etc/apparmor.d/usr.bin.tshark; do
  [[ -f $PROFILE ]] || continue
  command -v apparmor_parser >/dev/null || fail 'AppArmor profile found but apparmor_parser is unavailable.'
  LOCAL_NAME=$(basename "$PROFILE")
  grep -q "<local/$LOCAL_NAME>" "$PROFILE" || fail "Review $PROFILE: expected a site-local include."
  printf 'owner /var/lib/monitor-%s/captures/** r,\n' "$ROLE" > "/etc/apparmor.d/local/monitor-$ROLE-tshark"
  chmod 0644 /etc/apparmor.d/local/monitor-$ROLE-tshark
  touch "/etc/apparmor.d/local/$LOCAL_NAME"
  grep -q "^include if exists <local/monitor-$ROLE-tshark>$" "/etc/apparmor.d/local/$LOCAL_NAME" || printf "\ninclude if exists <local/monitor-$ROLE-tshark>\n" >> "/etc/apparmor.d/local/$LOCAL_NAME"
  apparmor_parser -r "$PROFILE"
done
install -d -m 0755 "$RELEASE"
cp -a "$WORK/backend" "$WORK/requirements.txt" "$WORK/VERSION" "$WORK/MANIFEST.json" "$RELEASE/"
if [[ $ROLE == panel ]]; then cp -a "$WORK/frontend" "$WORK/artifacts" "$RELEASE/"; fi
chmod -R a+rX "$RELEASE"
if [[ $family == apk ]]; then
  python3 -m virtualenv --no-download "$RELEASE/.venv"
else
  python3 -m venv "$RELEASE/.venv"
fi
# EL9 and AL3 may link Python against a SQLite predating RETURNING and
# MATERIALIZED. Build a private library for this venv, never replace host SQLite.
if [[ $family == rpm ]] && ! python3 -c 'import sqlite3,sys; sys.exit(sqlite3.sqlite_version_info < (3, 35, 0))'; then
  dnf install -y -q gcc glibc-devel
  python3 "$WORK/scripts/private_sqlite.py" "$WORK" "$RELEASE/.venv"
fi
"$RELEASE/.venv/bin/python" -c 'import sqlite3; db=sqlite3.connect(":memory:"); db.execute("WITH t AS MATERIALIZED (SELECT json_valid(1)) SELECT * FROM t"); print("SQLite", sqlite3.sqlite_version)'
"$RELEASE/.venv/bin/pip" install --disable-pip-version-check --no-cache-dir -q -r "$RELEASE/requirements.txt"
chmod -R a+rX "$RELEASE"
"$RELEASE/.venv/bin/python" -c 'import fastapi,uvicorn,zstandard,multipart,httpx'
if [[ $ROLE == agent ]]; then
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME WIRESHARK_CONFIG_DIR
runuser -u monitor-agent -- /usr/bin/dumpcap -D >/dev/null || fail 'dumpcap cannot enumerate interfaces. Check file capabilities, wireshark group and host capture restrictions.'
runuser -u monitor-agent -- /usr/bin/tshark -v >/dev/null
PROBE=$(runuser -u monitor-agent -- mktemp /var/lib/monitor-agent/captures/.install-probe.XXXXXX)
# Some systemd versions force NoNewPrivs when applying seccomp as a
# service user. Only adapt the candidate unit after reproducing that case.
probe_unit() {
  if [[ $family == apk ]]; then
    runuser -u monitor-agent -- "$@"
    return
  fi
  local -a properties=()
  local line
  while IFS= read -r line; do
    case "$line" in
      User=*|Group=*|SupplementaryGroups=*|CapabilityBoundingSet=*|NoNewPrivileges=*|Restrict*=*|LockPersonality=*|Protect*=*|PrivateTmp=*|ReadWritePaths=*)
        properties+=(-p "$line");;
    esac
  done < "$WORK/scripts/monitor-agent.service"
  if [[ $ID == alinux ]]; then
    # systemd 239 rejects some sandbox options on transient units. Use
    # a short-lived regular unit with the exact same service properties.
    local name="monitor-probe-$$.service" result=0
    local file="/run/systemd/system/$name"
    {
      printf '[Service]\nType=oneshot\n'
      for line in "${properties[@]}"; do
        if [[ $line != -p ]]; then printf '%s\n' "$line"; fi
      done
      if [[ $1 == /usr/bin/grep ]]; then
        printf '%s\n' 'ExecStart=/usr/bin/grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/self/status'
      else
        printf 'ExecStart=/usr/bin/dumpcap -q -i lo -f "udp and port 9" -a duration:1 -w %s\n' "$PROBE"
      fi
    } > "$file"
    systemctl daemon-reload
    systemctl start "$name" || result=$?
    if ((result)); then
      journalctl -u "$name" -n 20 -o cat --no-pager >&2 || true
      systemctl reset-failed "$name" || true
    fi
    rm -f -- "$file"
    systemctl daemon-reload
    return "$result"
  fi
  systemd-run --quiet --wait --pipe --collect "${properties[@]}" "$@"
}
probe_capture() {
  probe_unit /usr/bin/dumpcap -q -i lo -f 'udp and port 9' -a duration:1 -w "$PROBE"
}
if ! probe_capture 2>"$WORK/probe.log"; then
  if grep -qi 'permission' "$WORK/probe.log" && probe_unit /usr/bin/grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status; then
    echo 'systemd forced NoNewPrivs. Testing Agent without RestrictSUIDSGID, RestrictAddressFamilies and LockPersonality.' >&2
    sed -i -E '/^(RestrictSUIDSGID|RestrictAddressFamilies|LockPersonality)=/d' "$WORK/scripts/monitor-agent.service"
    probe_capture || { rm -f -- "$PROBE"; fail 'Service capture failed with file capabilities.'; }
  else
    cat "$WORK/probe.log" >&2
    rm -f -- "$PROBE"
    fail 'Low-privilege service capture failed; check capabilities and host capture policy.'
  fi
fi
if ! runuser -u monitor-agent -- /usr/bin/tshark -n -r "$PROBE" -T fields -e frame.number >/dev/null; then
  rm -f -- "$PROBE"
  fail 'TShark cannot read service-owned PCAPNG. Review the AppArmor local include and file permissions.'
fi
rm -f -- "$PROBE"
if [[ ! -f $ENVFILE ]]; then
if [[ -z $TOKEN_FILE ]]; then
  read -r -s -p 'One-time enrollment token (valid 10 minutes): ' ENROLLMENT </dev/tty; echo
  printf '%s' "$ENROLLMENT" > "$WORK/enrollment"
  unset ENROLLMENT
  TOKEN_FILE=$WORK/enrollment
else
  [[ -f $TOKEN_FILE && $(stat -c %a "$TOKEN_FILE") == 600 && $(stat -c %u "$TOKEN_FILE") == 0 ]] || fail 'Enrollment file must be root-owned, mode 0600.'
fi
# The bootstrap response is consumed in memory and written only to the restricted
# environment file. Neither permanent nor enrollment credentials are printed.
python3 - "$PANEL" "$ADVERTISE" "$TOKEN_FILE" "$CA_FILE" <<'PY'
import json,os,sqlite3,ssl,sys,time,urllib.error,urllib.parse,urllib.request
panel,advertise,file,ca=sys.argv[1:]
parts=urllib.parse.urlsplit(panel)
if parts.scheme!='https' and not (parts.scheme=='http' and parts.hostname in ('127.0.0.1','localhost','::1')):raise SystemExit('Panel needs HTTPS or an SSH loopback tunnel')
body={'enrollment_token':open(file).read().strip()}
if advertise:body['base_url']=advertise
body=json.dumps(body).encode()
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca or None)))
try:
    with opener.open(urllib.request.Request(panel.rstrip('/')+'/api/v1/enrollments/exchange',data=body,headers={'Content-Type':'application/json'}),timeout=30) as response:result=json.load(response)
except urllib.error.HTTPError as error:raise SystemExit('Enrollment refused (HTTP %s); create a fresh one-time credential and verify the advertised URL'%error.code)
with open('/etc/monitor-agent/credentials/token.env','w',encoding='ascii') as secret:
    secret.write('AGENT_TOKEN='+result['agent_token']+'\n')
fd=os.open('/etc/monitor-agent/agent.env',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o640)
with os.fdopen(fd,'w') as output:
    output.write('MONITOR_MODE=agent\nMONITOR_DATA_DIR=/var/lib/monitor-agent\nMONITOR_NO_WEB=1\n')
    if result['transport']=='wss':
        output.write('AGENT_PANEL_URL='+('wss' if parts.scheme=='https' else 'ws')+'://'+parts.netloc+'\nAGENT_NODE_ID='+result['node_id']+'\n')
    if ca:output.write('NODE_CA_BUNDLE=/etc/monitor-agent/panel-ca.pem\n')
database='/var/lib/monitor-agent/monitor.sqlite3'
if os.path.exists(database):
    with sqlite3.connect(database) as connection:
        if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_credentials'").fetchone():
            connection.execute('INSERT OR REPLACE INTO agent_credentials VALUES (1,?,?)',(result['agent_token'],time.time()))
print('Enrolled node '+result['node_id'])
PY
chown root:monitor-agent /etc/monitor-agent/agent.env
if [[ -n $CA_FILE ]]; then install -o root -g monitor-agent -m 0640 "$CA_FILE" /etc/monitor-agent/panel-ca.pem; fi
fi
elif [[ ! -f $ENVFILE ]]; then
  python3 - "$PASSWORD_FILE" "$PANEL" <<'PY'
import sys
from pathlib import Path
if not 12 <= len(Path(sys.argv[1]).read_text().strip()) <= 1024:
    raise SystemExit("Password must be 12 to 1024 characters")
if sys.argv[2] and sys.argv[2] != 'http://127.0.0.1:8765' and (not sys.argv[2].startswith("https://") or any(c.isspace() for c in sys.argv[2])):
    raise SystemExit("Expected HTTPS Panel origin")
PY
  install -m 0640 -g "$SERVICE_NAME" "$PASSWORD_FILE" "$CONFIG/credentials/admin-password"
  install -m 0640 -g "$SERVICE_NAME" "$WORK/scripts/panel.env.example" "$ENVFILE"
  if [[ -n $PANEL ]]; then printf 'PANEL_PUBLIC_URL=%s\n' "$PANEL" >> "$ENVFILE"; fi
fi
unit="$WORK/scripts/$SERVICE_NAME.service"
if [[ $family == rpm && $runtime == python3.11 ]]; then
  sed -i '/^\[Service\]/a Environment=MONITOR_STREAM_ZSTD=1' "$unit"
fi
if [[ $family == apk ]]; then unit="$WORK/scripts/monitor.openrc"; fi
if [[ -n $UPGRADE ]]; then
  python3 "$APP/deployment.py" "$ROLE" upgrade "$RELEASE" "$unit"
  exit 0
fi
ln -s "$RELEASE" "$APP/current.new"
mv -Tf "$APP/current.new" "$APP/current"
if [[ $family == apk ]]; then
  install -m 0755 "$unit" "/etc/init.d/$SERVICE_NAME"
  rc-update add "$SERVICE_NAME" default
  rc-service "$SERVICE_NAME" start 8>&-
else
  install -m 0644 "$unit" "/etc/systemd/system/$SERVICE_NAME.service"
  systemctl daemon-reload
  systemctl enable --now "$SERVICE_NAME"
fi
python3 "$WORK/scripts/deployment.py" "$ROLE" health "$RELEASE"
echo "$SERVICE_NAME @VERSION@ installed"
