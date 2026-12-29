#!/usr/bin/env bash
# Disposable hosted runners only. No host bind mounts or published ports.
set -Eeuo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
case "$1" in
  alpine)
    image=alpine:3.23
    deps='apk add --no-cache openrc bash python3 coreutils && echo rc_sys=docker >> /etc/rc.conf'
    ;;
  debian12|debian13)
    [[ $(uname -m) == aarch64 ]]
    image=debian:${1#debian}
    deps='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd-sysv procps python3 ca-certificates'
    ;;
  rocky9|rocky10|alma9|alma10|fedora|alinux3)
    case "$1" in
      rocky*) image=quay.io/rockylinux/rockylinux:${1#rocky} ;;
      alma*) image=almalinux:${1#alma} ;;
      fedora) image=fedora:44 ;;
      alinux3) image=alibaba-cloud-linux-3-registry.cn-hangzhou.cr.aliyuncs.com/alinux3/alinux3:latest ;;
    esac
    deps='dnf install -qy systemd procps-ng python3 ca-certificates util-linux'
    ;;
  *) exit 2 ;;
esac
echo "Host $(uname -m), image $image"
docker build --pull -t monitor-test - <<EOF
FROM $image
RUN $deps
EOF
# systemd needs its own writable cgroup namespace, mount operations and file capabilities.
if [[ $1 == alpine ]]; then
  box=$(docker run -d --init --tmpfs /run --tmpfs /tmp --cap-add NET_ADMIN monitor-test sleep 3600)
else
box=$(docker run -d --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp \
  -e container=docker monitor-test /sbin/init)
fi
trap 'docker rm -f "$box" >/dev/null' EXIT
inside() { docker exec "$box" "$@"; }
if [[ $1 == alpine ]]; then
  inside openrc default
else
for _ in {1..60}; do
  state=$(inside systemctl is-system-running 2>/dev/null || true)
  [[ $state == running || $state == degraded ]] && break
  sleep 1
done
[[ $state == running || $state == degraded ]] || { docker logs --tail 30 "$box"; exit 1; }
fi
inside cat /etc/os-release
inside uname -m
docker cp dist "$box":/dist
docker cp scripts/verify/verify-native.sh "$box":/
docker cp scripts/verify/verify-upgrade.py "$box":/
if [[ $1 == alpine ]]; then
  inside timeout 240 bash /verify-native.sh --disposable-host /dist || {
    inside ps -e -o comm,pid,ppid,state,wchan || true
    exit 1
  }
else
  inside bash /verify-native.sh --disposable-host /dist
fi
