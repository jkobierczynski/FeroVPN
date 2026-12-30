#!/usr/bin/env bash
# Set up a WireGuard tunnel from nothing with FeroVPN's terminal interface, then again
# from an exported file with its commands, and check that data goes through.
#
#   sudo scripts/with-private-nm.sh scripts/wireguard-tunnel.sh target/debug/ferovpn
#
# Must run inside with-private-nm.sh. The other side is a network namespace with a
# WireGuard interface of its own, at 192.0.2.1 and, inside the tunnel, 10.99.0.1.
# Without WireGuard in the kernel this tests everything up to the connection.
set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: $0 path/to/ferovpn" >&2; exit 2; }
[[ -n ${FEROVPN_NM_LOG:-} ]] || { echo "$0: run this inside with-private-nm.sh" >&2; exit 2; }
ferovpn=$(realpath "$1")
export LC_ALL=C.UTF-8

work=$(mktemp -d)
tmux=(tmux -u -S "$work/tmux" -f /dev/null)
cleanup() {
    "${tmux[@]}" kill-server 2>/dev/null || true
    ip netns del ferovpn-peer 2>/dev/null || true
    rm -rf "$work" ${peer_file:+"$peer_file"}
}
trap cleanup EXIT
cd "$work"

screen() { "${tmux[@]}" capture-pane -p; }
press() { "${tmux[@]}" send-keys "$@"; }
type_text() { "${tmux[@]}" send-keys -l -- "$1"; }
fail() {
    echo "FAILED: $*" >&2
    screen >&2 || true
    {
        wg show
        ip netns exec ferovpn-peer wg show
        ip address
        ip route show table all
        tail -40 "$FEROVPN_NM_LOG"
    } >&2 || true
    exit 1
}
# Waits until the screen shows some text.
see() {
    for _ in $(seq 100); do
        grep -qF -- "$1" <<<"$(screen)" && return
        sleep 0.1
    done
    fail "the screen does not show: $1"
}

# --- the other side ---

ip netns add ferovpn-peer
ip link add uplink type veth peer name eth0 netns ferovpn-peer
# NetworkManager could take the interface over and remove its address.
unmanaged() { [[ $(nmcli -g GENERAL.STATE device show uplink 2>/dev/null) == 10* ]]; }
for _ in $(seq 50); do
    nmcli device set uplink managed no 2>/dev/null && unmanaged && break
    sleep 0.1
done
unmanaged || fail "NetworkManager does not leave uplink alone"
ip addr add 192.0.2.10/24 dev uplink
ip link set uplink up
ip -n ferovpn-peer addr add 192.0.2.1/24 dev eth0
ip -n ferovpn-peer link set eth0 up
# Ubuntu's AppArmor profile lets wg read key files only here.
mkdir -p /etc/wireguard
peer_file=$(mktemp /etc/wireguard/ferovpn-test-XXXXXX)
wg genkey > "$peer_file"
peer_key=$(wg pubkey < "$peer_file")
if ip -n ferovpn-peer link add wg0 type wireguard 2>/dev/null; then
    has_wireguard=1
    ip netns exec ferovpn-peer wg set wg0 listen-port 51820 private-key "$peer_file"
    ip -n ferovpn-peer addr add 10.99.0.1/24 dev wg0
    ip -n ferovpn-peer link set wg0 up
fi

# --- the terminal interface ---

"${tmux[@]}" new-session -d -x 80 -y 24 "$ferovpn --allow-root; echo ended; sleep 60"
see "There are no VPN profiles yet"
press n
see "w: WireGuard"
press w
see "New WireGuard profile"
type_text home
press Tab Tab
type_text 10.99.0.2/24
press Down Down Down
type_text "$peer_key"
press Enter
type_text 192.0.2.1:51820
press Enter
type_text 10.99.0.0/24
press Enter
type_text 1
see "10.99.0.0/24"
# What a user would copy to the other side.
own_key=$(screen | sed -n 's/.*Own public key *\([A-Za-z0-9+/=]\{44\}\).*/\1/p')
[[ -n $own_key ]] || fail "no public key on the screen"
press C-s
see "Enter save"
press Enter
see "○ home"
# nmcli 1.36 sometimes leaves out a secret that is stored, so an empty answer is no proof.
for _ in $(seq 5); do
    stored=$(nmcli -g wireguard.private-key --show-secrets connection show home)
    [[ -z $stored ]] || break
done
[[ -n $stored && $(wg pubkey <<<"$stored") == "$own_key" ]] ||
    fail "the stored key is not the one on the screen"
echo "ok: made a profile in the terminal interface"

"$ferovpn" export home --with-secrets --output home.conf
[[ $(stat -c %a home.conf) == 600 ]] || fail "others can read the exported keys"

if [[ -z ${has_wireguard:-} ]]; then
    [[ ! -e /sys/module/wireguard ]] || fail "WireGuard is there but does not work"
    press Enter
    see "the connection failed"
    echo "SKIPPED the rest: this kernel has no WireGuard"
    exit
fi

ip netns exec ferovpn-peer wg set wg0 peer "$own_key" allowed-ips 10.99.0.2/32
press Enter
see "● home"
ping -c 1 -W 5 10.99.0.1 >/dev/null || fail "no answer through the tunnel"
see "received"
echo "ok: connected in the terminal interface"

# Renaming it does not disturb the connection.
index=$(cat /sys/class/net/wg0/ifindex)
press e
see "Edit profile"
type_text -2
press C-s
see "home → home-2"
press Enter
see "Reconnect now?"
press n
see "● home-2"
[[ $(cat /sys/class/net/wg0/ifindex) == "$index" ]] || fail "saving restarted the tunnel"
press q
see "ended"
ping -c 1 -W 5 10.99.0.1 >/dev/null || fail "quitting closed the tunnel"
echo "ok: edited an active profile and quit"

# --- the commands ---

"$ferovpn" status home-2 | tee status.txt
grep -q "home-2: Up" status.txt || fail "wrong status"
"$ferovpn" down home-2
! ping -c 1 -W 1 10.99.0.1 >/dev/null || fail "there is an answer without a tunnel"
"$ferovpn" import home.conf --name copy
"$ferovpn" up copy
ping -c 1 -W 5 10.99.0.1 >/dev/null || fail "no answer through the imported tunnel"
"$ferovpn" down copy
echo "ok: exported, imported and connected with commands"
