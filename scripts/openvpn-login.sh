#!/usr/bin/env bash
# Import an .ovpn file with FeroVPN's terminal interface and connect with a password and a
# one-time code, then do the same with its commands.
#
#   sudo scripts/with-private-nm.sh scripts/openvpn-login.sh target/debug/ferovpn
#
# Must run inside with-private-nm.sh. The other side is a network namespace with two
# OpenVPN servers at 192.0.2.1, reachable inside their tunnels at 10.88.0.1 and 10.89.0.1:
#
#   office  asks for the code together with the password ("static challenge"), and for a
#           certificate, whose key has a password
#   lab     asks for the code after the password ("dynamic challenge")
#
# The only user is alice, with password "alice pässwörd".
set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: $0 path/to/ferovpn" >&2; exit 2; }
[[ -n ${FEROVPN_NM_LOG:-} ]] || { echo "$0: run this inside with-private-nm.sh" >&2; exit 2; }
ferovpn=$(realpath "$1")
export LC_ALL=C.UTF-8

work=$(mktemp -d)
chmod 0755 "$work"
export HOME=$work/home
mkdir -m 0755 "$HOME" "$work/tmp"
chmod 1777 "$work/tmp"
tmux=(tmux -u -S "$work/tmux" -f /dev/null)
pids=()
cleanup() {
    "${tmux[@]}" kill-server 2>/dev/null || true
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    ip netns del ferovpn-openvpn 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT
cd "$work"

screen() { "${tmux[@]}" capture-pane -p; }
press() { "${tmux[@]}" send-keys "$@"; }
type_text() { "${tmux[@]}" send-keys -l -- "$1"; }
fail() {
    echo "FAILED: $*" >&2
    { screen; tail -n 30 office.log lab.log "$FEROVPN_NM_LOG"; } >&2 || true
    exit 1
}
# Waits until the screen shows some text.
see() {
    for _ in $(seq 200); do
        grep -qF -- "$1" <<<"$(screen)" && return
        sleep 0.1
    done
    fail "the screen does not show: $1"
}
# Runs a command that must fail and say something.
refuse() {
    local text=$1 output
    shift
    ! output=$("$@" 2>&1) || fail "this should not work: $*"
    grep -qF -- "$text" <<<"$output" || fail "not the expected message: $output"
}
reaches() { ping -c 1 -W 5 "$1" >/dev/null; }

# --- certificates ---

{
    openssl req -x509 -newkey rsa:2048 -nodes -days 60 -subj "/CN=FeroVPN test CA" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca.key -out ca.pem
    for name in server client; do
        openssl req -newkey rsa:2048 -nodes -subj "/CN=$name.test" -keyout $name.key -out $name.csr
        openssl x509 -req -in $name.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 60 \
            -out $name.pem -extfile <(printf '%s\n' "extendedKeyUsage=${name}Auth" \
                "keyUsage=digitalSignature,keyEncipherment")
    done
    openssl pkcs8 -topk8 -v2 aes256 -passout pass:key-secret -in client.key -out client-locked.key
} 2>/dev/null
openvpn --genkey secret tls.key

# --- the network ---

ip netns add ferovpn-openvpn
ip link add uplink type veth peer name eth0 netns ferovpn-openvpn
ip -n ferovpn-openvpn addr add 192.0.2.1/24 dev eth0
ip -n ferovpn-openvpn link set lo up
ip -n ferovpn-openvpn link set eth0 up
nmcli device set uplink managed yes
# NetworkManager starts a VPN only on top of a connection that has a default route.
nmcli -g GENERAL.STATE connection add type ethernet con-name uplink ifname uplink \
    autoconnect no ipv4.method manual ipv4.addresses 192.0.2.10/24 \
    ipv4.gateway 192.0.2.254 ipv6.method disabled >/dev/null
nmcli --wait 20 connection up uplink >/dev/null

# --- the servers ---

otp_key=3132333435363738393031323334353637383930
code() { oathtool --totp "$otp_key"; }

cat > verify <<SCRIPT
#!/usr/bin/env bash
# Called by the servers with a file that has the user name and the password.
{ read -r user; IFS= read -r password; } < "\$1"
right="alice pässwörd"
is_code() { oathtool --totp --window 1 "$otp_key" "\$1" >/dev/null; }
[[ \$user == alice ]] || exit 1
if [[ \$server == office ]]; then
    IFS=: read -r kind password code <<<"\$password"
    [[ \$kind == SCRV1 && \$(base64 -d <<<"\$password") == "\$right" ]] || exit 1
    is_code "\$(base64 -d <<<"\$code")"
elif [[ \$password == CRV1::state-1::* ]]; then
    is_code "\${password##*::}"
elif [[ \$password == "\$right" ]]; then
    echo "CRV1:R,E:state-1:\$(base64 <<<alice):Enter the code from your phone" > "\$auth_failed_reason_file"
    exit 1
else
    exit 1
fi
SCRIPT
chmod 0755 verify

start_server() { # name port network options...
    local name=$1 port=$2 network=$3
    shift 3
    ip netns exec ferovpn-openvpn openvpn --dev "tun-$name" --dev-type tun --local 192.0.2.1 \
        --port "$port" --topology subnet --server "$network" 255.255.255.0 \
        --ca ca.pem --cert server.pem --key server.key --dh none \
        --tmp-dir "$work/tmp" --script-security 2 --setenv server "$name" \
        --auth-user-pass-verify "$work/verify" via-file --keepalive 5 30 --verb 3 \
        "$@" > "$name.log" 2>&1 &
    pids+=($!)
    for _ in $(seq 100); do
        grep -q "Initialization Sequence Completed" "$name.log" && return
        sleep 0.1
    done
    fail "the server $name did not start"
}
start_server office 1194 10.88.0.0 --proto udp --tls-crypt tls.key
start_server lab 1195 10.89.0.0 --proto tcp-server --verify-client-cert none

{
    cat <<CONF
# What an administrator would send
client
dev tun
proto udp
remote 192.0.2.1 1194
nobind
persist-key
auth-user-pass
static-challenge "Enter your token" 1
remote-cert-tls server
verify-x509-name server.test name
data-ciphers AES-256-GCM:AES-128-GCM
up /etc/openvpn/never-run
verb 3
CONF
    for part in "ca ca.pem" "cert client.pem" "key client-locked.key" "tls-crypt tls.key"; do
        read -r name file <<<"$part"
        printf '<%s>\n%s\n</%s>\n' "$name" "$(cat "$file")" "$name"
    done
} > office.ovpn
chmod 0600 office.ovpn
printf '%s\n' client "dev tun" "proto tcp" "remote 192.0.2.1 1195" auth-user-pass \
    "remote-cert-tls server" "ca ca.pem" > lab.ovpn

# --- the terminal interface ---

"${tmux[@]}" new-session -d -x 80 -y 24 "$ferovpn --allow-root; echo ended; sleep 60"
see "There are no VPN profiles yet"
press i
see "File:"
type_text office.ovpn
press Enter
see "up /etc/openvpn/never-run"
press e
see "New OpenVPN profile"
press Down Down Down Down Down
type_text alice
press C-s
see "Enter save"
press Enter
see "○ office"
# Old plugins do not know the data ciphers, and FeroVPN says so.
! grep -q "stored differently" <<<"$(screen)" || press Enter
folder=$(echo "$HOME"/.cert/ferovpn/*)
[[ $(stat -c %a "$folder") == 700 ]] || fail "others can open the folder with the keys"
[[ $(stat -c %a "$folder"/* | sort -u) == 600 ]] || fail "others can read the keys"
echo "ok: imported a file in the terminal interface"

press Enter
see 'Log in to "office"'
see "Enter your token"
type_text "key-secret"
press Enter
type_text "wrong"
press Enter
type_text "$(code)"
press Enter
see "was not accepted"
grep -q "AUTH_FAILED" office.log || fail "the server did not see the wrong password"
type_text "alice pässwörd"
press Enter
type_text "$(code)"
see "$(code)"
press Enter
see "● office"
reaches 10.88.0.1 || fail "no answer through the tunnel"
echo "ok: connected with a password and a one-time code"

press Enter
see "○ office"
press Enter
see 'Log in to "office"'
press Escape
see "nobody entered the password"
press q q
see "ended"
echo "ok: disconnected, and cancelled a login"

# --- the commands ---

! "$ferovpn" show office --json | grep -E "alice p|key-secret|PRIVATE" || fail "a secret is shown"
printf '%s\n' key-secret "alice pässwörd" "$(code)" | "$ferovpn" up office
reaches 10.88.0.1 || fail "no answer through the tunnel"
"$ferovpn" down office
refuse "the login was refused" "$ferovpn" up office \
    < <(printf '%s\n' key-secret wrong "$(code)")
refuse "nobody entered the password" "$ferovpn" up office </dev/null

"${tmux[@]}" kill-server 2>/dev/null || true
"${tmux[@]}" new-session -d -x 80 -y 24 "$ferovpn up office; echo ended with \$?; sleep 60"
see "Private key password:"
type_text key-secret
press Enter
see "Password:"
type_text "alice pässwörd"
press Enter
see "Enter your token:"
type_text "$(code)"
see "Enter your token: $(code)"
press Enter
see "ended with 0"
! grep -qE "key-secret|pässwörd" <<<"$(screen)" || fail "a password is on the screen"
reaches 10.88.0.1 || fail "no answer through the tunnel"
"$ferovpn" down office
"${tmux[@]}" kill-server
echo "ok: connected with commands"

"$ferovpn" import lab.ovpn --user alice
if ! grep -q "OpenVPN 2.[6-9]" lab.log; then
    echo "SKIPPED the rest: this server cannot ask for a code after the password"
else
    printf '%s\n' "alice pässwörd" "$(code)" | "$ferovpn" up lab
    reaches 10.89.0.1 || fail "no answer through the tunnel"
    "$ferovpn" down lab
    echo "ok: answered a question that came after the password"

    # With a stored password, only newer plugins keep the code apart from it.
    has_password() {
        nmcli -g vpn.secrets --show-secrets connection show lab | grep -q "password = alice pässwörd"
    }
    nmcli connection modify lab +vpn.data password-flags=0 vpn.secrets "password=alice pässwörd"
    if nmcli -g vpn.data connection show lab | grep -q challenge-response-flags; then
        code | "$ferovpn" up lab
        reaches 10.89.0.1 || fail "no answer through the tunnel"
        "$ferovpn" down lab
    else
        refuse "would store it for all users" "$ferovpn" up lab < <(code)
    fi
    has_password || has_password || fail "something else took the place of the password"
fi
# In its answers NetworkManager 1.58 includes what it only has in memory, so look at the files.
! grep -rsE "challenge-response *[=:]|SCRV1|CRV1|key-secret" /etc/NetworkManager /etc/netplan /run/NetworkManager ||
    fail "NetworkManager stored something from a login"
! grep -qE "SCRV1|CRV1|key-secret|alice p" "$FEROVPN_NM_LOG" || fail "a secret is in the log"
echo "ok: no password or code was stored"

# --- deleting ---

"${tmux[@]}" new-session -d -x 80 -y 24 "$ferovpn --allow-root; echo ended; sleep 60"
see "office"
press Down x
see 'Delete "office"?'
press y
see "Deleted."
[[ ! -e $folder ]] || fail "the keys are still there"
echo "ok: deleted the profile and its keys"
