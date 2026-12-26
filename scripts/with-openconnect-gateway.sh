#!/usr/bin/env bash
# Run a command next to three throwaway OpenConnect gateways.
#
#   sudo scripts/with-private-nm.sh scripts/with-openconnect-gateway.sh command [args...]
#
# Must run inside with-private-nm.sh. The gateways live in a network namespace of
# their own, behind a cable that the private NetworkManager manages:
#
#   https://vpn.test   ocserv: login group, user name and password
#   https://otp.test   ocserv: the same and then a one-time code
#   https://sso.test   the first ocserv behind simulated Cisco single sign-on
#
# Through a tunnel the gateway answers on 10.77.0.1 (10.78.0.1 for otp.test), which is
# unreachable without one. The only user is alice, with password "alice-pässwörd".
#
# The network namespace "ferovpn-laptop" is another machine that reaches this one with
# SSH, for logins with a browser that is somewhere else.
#
# The command sees:
#
#   FEROVPN_GATEWAY_CA        certificate that signed all gateways
#   FEROVPN_GATEWAY_LOG       log of the first ocserv
#   FEROVPN_SSO_LOG           log of the single sign-on gateway
#   FEROVPN_GATEWAY_OTP_KEY   hexadecimal TOTP key of alice
#   FEROVPN_LAPTOP_SSH_CONFIG for ssh on the laptop; this machine is called "server"
set -euo pipefail

[[ $# -gt 0 ]] || { echo "usage: $0 command [args...]" >&2; exit 2; }
[[ -n ${FEROVPN_NM_LOG:-} ]] || { echo "$0: run this inside with-private-nm.sh" >&2; exit 2; }

# The machine may need a proxy to reach the internet; the gateways are not there.
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
chmod 0755 "$work"
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    ip netns del ferovpn-gw 2>/dev/null || true
    ip netns del ferovpn-laptop 2>/dev/null || true
    umount /etc/hosts 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

# --- certificates ---

openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=FeroVPN test CA" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=vpn.test" \
    -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
    -CAcreateserial -days 30 -out "$work/server.pem" \
    -extfile <(printf '%s\n' "subjectAltName=DNS:vpn.test,DNS:otp.test,DNS:sso.test" \
        "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid") 2>/dev/null

# --- the user ---

otp_key=3132333435363738393031323334353637383930
printf 'alice-pässwörd\nalice-pässwörd\n' | ocpasswd -c "$work/passwd" -g office,lab alice
echo "HOTP/T30 alice - $otp_key" > "$work/otp"

# --- the network ---

ip netns add ferovpn-gw
ip netns add ferovpn-laptop
ip link add uplink type veth peer name eth0 netns ferovpn-gw
ip link add eth1 netns ferovpn-gw type veth peer name eth0 netns ferovpn-laptop
ip -n ferovpn-gw link add lan type bridge
for port in eth0 eth1; do ip -n ferovpn-gw link set $port master lan up; done
for host in 1 2 3; do ip -n ferovpn-gw addr add 192.0.2.$host/24 dev lan; done
ip -n ferovpn-laptop addr add 192.0.2.20/24 dev eth0
ip -n ferovpn-gw link set lo up
ip -n ferovpn-gw link set lan up
ip -n ferovpn-laptop link set lo up
ip -n ferovpn-laptop link set eth0 up
nmcli device set uplink managed yes
# NetworkManager starts a VPN only on top of a connection that has a default route.
# This one leads nowhere, so that nothing behind the gateways answers without a tunnel.
nmcli -g GENERAL.STATE connection add type ethernet con-name uplink ifname uplink \
    autoconnect no ipv4.method manual ipv4.addresses 192.0.2.10/24 \
    ipv4.gateway 192.0.2.254 ipv6.method disabled >/dev/null
nmcli --wait 20 connection up uplink >/dev/null

{ cat /etc/hosts; printf '%s\n' "192.0.2.1 vpn.test" "192.0.2.2 sso.test" "192.0.2.3 otp.test"; } > "$work/hosts"
mount --bind "$work/hosts" /etc/hosts

# --- the gateways ---

export FEROVPN_GATEWAY_CA=$work/ca.pem
export FEROVPN_GATEWAY_LOG=$work/vpn.log
export FEROVPN_SSO_LOG=$work/sso.log
export FEROVPN_GATEWAY_OTP_KEY=$otp_key

start_ocserv() { # name address network authentication
    cat > "$work/$1.conf" <<CONF
auth = "$4"
listen-host = $2
tcp-port = 443
udp-port = 443
run-as-user = nobody
run-as-group = $(id -gn nobody)
socket-file = $work/$1.sock
pid-file = $work/$1.pid
server-cert = $work/server.pem
server-key = $work/server.key
isolate-workers = false
max-clients = 16
max-same-clients = 0
max-ban-score = 0
rate-limit-ms = 0
cookie-timeout = 300
dpd = 60
device = $1
ipv4-network = $3.0
ipv4-netmask = 255.255.255.0
dns = $3.1
route = $3.0/255.255.255.0
cisco-client-compat = true
select-group = office
select-group = lab
auto-select-group = false
CONF
    ip netns exec ferovpn-gw ocserv --foreground --debug 2 --config "$work/$1.conf" \
        >"$work/$1.log" 2>&1 &
    pids+=($!)
}
start_ocserv vpn 192.0.2.1 10.77.0 "plain[passwd=$work/passwd]"
start_ocserv otp 192.0.2.3 10.78.0 "plain[passwd=$work/passwd,otp=$work/otp]"
ip netns exec ferovpn-gw python3 "$here/sso-gateway.py" --cert "$work/server.pem" \
    --key "$work/server.key" --ca "$work/ca.pem" >"$FEROVPN_SSO_LOG" 2>&1 &
pids+=($!)

for address in 192.0.2.1 192.0.2.2 192.0.2.3; do
    for _ in $(seq 100); do
        (exec 3<>"/dev/tcp/$address/443") 2>/dev/null && continue 2
        sleep 0.1
    done
    echo "the gateway on $address did not start:" >&2
    cat "$work"/*.log >&2
    exit 1
done

# --- the way in for the laptop ---

export FEROVPN_LAPTOP_SSH_CONFIG=$work/ssh_config
ssh-keygen -q -t ed25519 -N '' -f "$work/host_key"
ssh-keygen -q -t ed25519 -N '' -f "$work/user_key"
cat > "$work/sshd_config" <<CONF
ListenAddress 192.0.2.10
HostKey $work/host_key
AuthorizedKeysFile $work/user_key.pub
PermitRootLogin yes
StrictModes no
# Without PAM, sshd refuses accounts that have no password, such as root in containers.
UsePAM yes
PidFile none
CONF
cat > "$FEROVPN_LAPTOP_SSH_CONFIG" <<CONF
Host server
    HostName 192.0.2.10
    User root
    IdentityFile $work/user_key
    UserKnownHostsFile /dev/null
    StrictHostKeyChecking no
    ExitOnForwardFailure yes
    BatchMode yes
    LogLevel ERROR
CONF
mkdir -p /run/sshd
"$(command -v sshd)" -D -f "$work/sshd_config" -E "$work/sshd.log" &
pids+=($!)

"$@" && exit
status=$?
tail -n 30 "$FEROVPN_NM_LOG" "$work"/*.log >&2
exit $status
