#!/usr/bin/env bash
# Run a command against a throwaway NetworkManager.
#
#   sudo scripts/with-private-nm.sh cargo test -p ferovpn-nm --test real_nm -- --ignored
#
# The daemon gets its own D-Bus, network namespace and mount namespace, with
# empty tmpfs directories over every place it stores state. The host's
# NetworkManager, profiles and network interfaces are never touched.
#
# The command sees the private bus as DBUS_SYSTEM_BUS_ADDRESS and the daemon's log
# as $FEROVPN_NM_LOG. Two optional variables change what it finds:
#
#   FEROVPN_NM_PROFILES  directory of .nmconnection files to start with
#   FEROVPN_NM_ROOT      directory holding another distribution, whose
#                        NetworkManager is used instead of the installed one
set -euo pipefail

if [[ ${1:-} != --inside ]]; then
    [[ $# -gt 0 ]] || { echo "usage: $0 command [args...]" >&2; exit 2; }
    [[ $EUID -eq 0 ]] || { echo "$0: needs root to create namespaces" >&2; exit 2; }
    exec unshare --net --mount --propagation private -- "$0" --inside "$@"
fi
shift

root=${FEROVPN_NM_ROOT:-}
work=$(mktemp -d)
pids=()
mkdir "$work/none"
chmod 0711 "$work" # VPN plugins reach the bus as users of their own
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    if [[ -n $root ]]; then
        umount "$root$work" && rmdir "$root$work" || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

ip link set lo up
# With a writable /sys the daemon waits for udev, which knows nothing about interfaces
# in this namespace, and leaves them unmanaged.
mount -t sysfs -o ro sysfs /sys
# Ubuntu's NetworkManager stores profiles under /etc/netplan, so that is covered too.
for dir in /etc/NetworkManager /var/lib/NetworkManager /run/NetworkManager /etc/netplan /run/netplan; do
    [[ -d $root$dir ]] || { [[ $dir != /etc/* ]] && mkdir -p "$root$dir"; } || continue
    mount -t tmpfs -o mode=0755 tmpfs "$root$dir"
done
mkdir -p "$root/etc/NetworkManager/system-connections"
if [[ -n ${FEROVPN_NM_PROFILES:-} ]]; then
    install -m 0600 -o root -g root "$FEROVPN_NM_PROFILES"/*.nmconnection \
        "$root/etc/NetworkManager/system-connections/"
fi

nm=(NetworkManager)
if [[ -n $root ]]; then
    for dir in proc sys dev; do mount --rbind "/$dir" "$root/$dir"; done
    mkdir -p "$root$work"
    mount --bind "$work" "$root$work"
    nm=(chroot "$root" NetworkManager)
fi

cat > "$work/nm.conf" <<'CONF'
[main]
plugins=keyfile
auth-polkit=false
dns=none
rc-manager=unmanaged
no-auto-default=*
[logging]
level=INFO
CONF

cat > "$work/bus.conf" <<CONF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path=$work/bus</listen>
  <policy context="default">
    <allow user="*"/><allow own="*"/>
    <allow send_type="method_call"/><allow send_type="signal"/>
    <allow send_requested_reply="true"/><allow receive_type="method_call"/>
    <allow receive_type="signal"/><allow receive_requested_reply="true"/>
  </policy>
</busconfig>
CONF

export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$work/bus"
export FEROVPN_NM_LOG="$work/nm.log"

dbus-daemon --config-file="$work/bus.conf" --nofork --nopidfile 2>"$work/bus.log" &
pids+=($!)
for _ in $(seq 100); do [[ -S $work/bus ]] && break; sleep 0.05; done
# OpenVPN runs the plugin's helper without environment, so it looks in the usual place.
mkdir -p "$root/run/dbus"
mount -t tmpfs -o mode=0755 tmpfs "$root/run/dbus"
ln -s "$work/bus" "$root/run/dbus/system_bus_socket"

# With --debug it does not go to the background, and logs to standard error.
# The real daemon does not see a user's proxy settings either.
env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
    "${nm[@]}" --debug --config="$work/nm.conf" --config-dir="$work/none" \
    --system-config-dir="$work/none" >"$FEROVPN_NM_LOG" 2>&1 &
pids+=($!)
for _ in $(seq 100); do
    [[ $(nmcli -t -f RUNNING general 2>/dev/null) == running ]] && ready=1 && break
    sleep 0.1
done
[[ -n ${ready:-} ]] || { echo "NetworkManager did not start:" >&2; cat "$FEROVPN_NM_LOG" >&2; exit 1; }

"$@"
