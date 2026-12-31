//! Profiles and connections as text and as JSON.

use ferovpn_core::check::{Finding, Level};
use ferovpn_core::openvpn::{
    Auth, Compression, Keeper, KeyFile, OvpnProfile, Password, SharedKey, TlsKind,
};
use ferovpn_core::profile::{ConnState, Profile, ProfileEntry, Status, Traffic};
use ferovpn_core::review::{join, openvpn_values, yes_no};
use ferovpn_core::t;
use ferovpn_core::text::clean;
use ferovpn_core::wireguard::{Secret, WgProfile};
use serde_json::{Value, json};

pub fn state(state: ConnState) -> String {
    match state {
        ConnState::Down => t!("state-down"),
        ConnState::Connecting => t!("state-connecting"),
        ConnState::Up => t!("state-up"),
        ConnState::Disconnecting => t!("state-disconnecting"),
    }
}

pub fn finding(finding: &Finding) -> String {
    match finding.level {
        Level::Error => t!("finding-error", text = finding),
        Level::Warning => t!("finding-warning", text = finding),
    }
}

pub fn traffic(traffic: Traffic) -> String {
    t!("traffic", received = bytes(traffic.received), sent = bytes(traffic.sent))
}

fn bytes(count: u64) -> String {
    let mut value = count as f64;
    for unit in ["B", "KiB", "MiB", "GiB"] {
        if value < 1024.0 {
            return if unit == "B" { format!("{count} B") } else { format!("{value:.1} {unit}") };
        }
        value /= 1024.0;
    }
    format!("{value:.1} TiB")
}

/// The profile and its connection as names and values.
pub fn details(entry: &ProfileEntry, status: &Status) -> Vec<(String, String)> {
    let mut rows = vec![
        (t!("label-type"), entry.kind().to_string()),
        (t!("label-state"), state(status.state)),
    ];
    rows.extend(connection(status));
    rows.push((t!("field-autoconnect"), yes_no(entry.autoconnect)));
    match &entry.profile {
        Profile::WireGuard(profile) => rows.extend(wireguard(profile)),
        Profile::OpenVpn(profile) => {
            let values = openvpn_values(profile).into_iter();
            let set = values.filter(|(_, value)| !value.is_empty());
            rows.extend(set.map(|(field, value)| (field.label(), value)));
        }
        Profile::Other { gateway, user, .. } => {
            rows.extend(gateway.clone().map(|gateway| (t!("label-gateway"), gateway)));
            rows.extend(user.clone().map(|user| (t!("label-user"), user)));
        }
    }
    rows.extend(entry.problem.clone().map(|problem| (t!("label-problem"), problem)));
    rows.into_iter().map(|(name, value)| (name, clean(&value))).collect()
}

/// What is known about a connection that is not down.
pub fn connection(status: &Status) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    if let Some(counters) = status.traffic {
        rows.push((t!("label-traffic"), traffic(counters)));
    }
    if seems_unanswered(status) {
        rows.push((t!("label-note"), t!("nothing-received")));
    }
    rows
}

/// WireGuard is up whether or not the other side answers, so this is the only sign.
fn seems_unanswered(status: &Status) -> bool {
    status.state == ConnState::Up
        && status.traffic.is_some_and(|traffic| traffic.received == 0 && traffic.sent > 0)
}

fn wireguard(profile: &WgProfile) -> Vec<(String, String)> {
    let mut rows = vec![(t!("field-interface"), profile.interface.clone())];
    let mut add = |name: String, value: String| {
        if !value.is_empty() {
            rows.push((name, value));
        }
    };
    let own_key = profile.private_key.known().map(|key| key.public().to_string());
    add(t!("field-own-public-key"), own_key.unwrap_or_default());
    add(t!("field-addresses"), join(&profile.addresses));
    let dns = profile.dns.iter().map(ToString::to_string).chain(profile.dns_search.iter().cloned());
    add(t!("field-dns"), dns.collect::<Vec<_>>().join(", "));
    add(t!("field-listen-port"), profile.listen_port.map(|n| n.to_string()).unwrap_or_default());
    add(t!("field-mtu"), profile.mtu.map(|n| n.to_string()).unwrap_or_default());
    add(
        t!("field-firewall-mark"),
        profile.firewall_mark.map(|n| n.to_string()).unwrap_or_default(),
    );
    if !profile.routes {
        add(t!("field-routes"), yes_no(false));
    }
    for (index, peer) in profile.peers.iter().enumerate() {
        let key = peer.public_key.map(|key| key.to_string()).unwrap_or_default();
        add(t!("peer-number", number = index + 1), key);
        let endpoint = peer.endpoint.as_ref().map(ToString::to_string);
        add(format!("  {}", t!("field-endpoint")), endpoint.unwrap_or_default());
        add(format!("  {}", t!("field-allowed-ips")), join(&peer.allowed_ips));
        if peer.preshared_key != Secret::None {
            add(format!("  {}", t!("field-preshared-key")), t!("secret-hidden"));
        }
        if peer.keepalive != 0 {
            let seconds = t!("seconds", number = peer.keepalive);
            add(format!("  {}", t!("field-keepalive")), seconds);
        }
    }
    rows
}

/// Prints names and values in two columns.
pub fn print_rows(rows: &[(String, String)]) {
    let width = rows.iter().map(|(name, _)| name.chars().count()).max().unwrap_or(0);
    for (name, value) in rows {
        println!("{name:width$}  {value}");
    }
}

// The names in JSON are part of the interface and are not translated.

pub fn json_entry(entry: &ProfileEntry, status: &Status) -> Value {
    json!({
        "id": entry.id.0,
        "name": entry.name,
        "type": entry.kind().to_string().to_lowercase(),
        "autoconnect": entry.autoconnect,
        "state": json_state(status.state),
        "problem": entry.problem,
    })
}

pub fn json_details(entry: &ProfileEntry, status: &Status) -> Value {
    let mut value = json_entry(entry, status);
    match &entry.profile {
        Profile::WireGuard(profile) => value["wireguard"] = json_wireguard(profile),
        Profile::OpenVpn(profile) => value["openvpn"] = json_openvpn(profile),
        Profile::Other { gateway, user, .. } => {
            value["gateway"] = json!(gateway);
            value["user"] = json!(user);
        }
    }
    value
}

fn json_wireguard(profile: &WgProfile) -> Value {
    let secret = |secret: &Secret| (*secret != Secret::None).then_some("hidden");
    let strings = |items: Vec<String>| json!(items);
    let peers: Vec<_> = profile
        .peers
        .iter()
        .map(|peer| {
            json!({
                "public_key": peer.public_key.map(|key| key.to_string()),
                "preshared_key": secret(&peer.preshared_key),
                "allowed_ips": strings(peer.allowed_ips.iter().map(|n| n.to_string()).collect()),
                "endpoint": peer.endpoint.as_ref().map(|endpoint| endpoint.to_string()),
                "keepalive": peer.keepalive,
            })
        })
        .collect();
    json!({
        "interface": profile.interface,
        "private_key": secret(&profile.private_key),
        "public_key": profile.private_key.known().map(|key| key.public().to_string()),
        "addresses": strings(profile.addresses.iter().map(|n| n.to_string()).collect()),
        "dns": strings(profile.dns.iter().map(|n| n.to_string()).collect()),
        "dns_search": profile.dns_search,
        "listen_port": profile.listen_port,
        "mtu": profile.mtu,
        "firewall_mark": profile.firewall_mark,
        "routes": profile.routes,
        "peers": peers,
    })
}

fn json_openvpn(profile: &OvpnProfile) -> Value {
    fn file(file: &Option<KeyFile>) -> Option<String> {
        file.as_ref().map(ToString::to_string)
    }
    let shared = |key: &SharedKey| json!({ "file": file(&key.file), "direction": key.direction });
    let password = |password: &Password| match password {
        Password::Ask => "ask",
        Password::Stored(_) | Password::Kept(Keeper::System | Keeper::FirstAnswer) => "system",
        Password::Kept(Keeper::Keyring) => "keyring",
        Password::Kept(Keeper::NotRequired) => "not-required",
    };
    let word = |word: &str| (!word.is_empty()).then(|| word.to_owned());
    let auth = profile.auth;
    json!({
        "gateways": profile.gateways.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "port": profile.port,
        "protocol": if profile.tcp { "tcp" } else { "udp" },
        "authentication": match auth {
            Auth::Certificate => "certificate",
            Auth::Password => "password",
            Auth::Both => "password-and-certificate",
            Auth::StaticKey => "static-key",
        },
        "password": auth.has_password().then(|| password(&profile.password)),
        "user": word(&profile.user),
        "one_time_code": auth.has_password() && profile.code.is_some(),
        "ca": file(&profile.ca),
        "certificate": file(&profile.certificate),
        "key": file(&profile.key),
        "key_password": auth.has_certificate().then(|| password(&profile.key_password)),
        "static_key": shared(&profile.static_key),
        "tls_key_type": (profile.tls_kind != TlsKind::None).then(|| profile.tls_kind.to_string()),
        "tls_key": shared(&profile.tls_key),
        "data_ciphers": profile.data_ciphers,
        "cipher": word(&profile.cipher),
        "digest": word(&profile.digest),
        "compression": (profile.compression != Compression::Unset)
            .then(|| profile.compression.to_string()),
        "mtu": profile.mtu,
        "server_certificate": profile.server_certificate,
        "server_name": profile.server_name.as_ref().map(ToString::to_string),
        "all_traffic": profile.all_traffic,
    })
}

pub fn json_status(entry: &ProfileEntry, status: &Status) -> Value {
    json!({
        "id": entry.id.0,
        "name": entry.name,
        "state": json_state(status.state),
        "interface": status.interface,
        "addresses": status.addresses,
        "received_bytes": status.traffic.map(|traffic| traffic.received),
        "sent_bytes": status.traffic.map(|traffic| traffic.sent),
    })
}

fn json_state(state: ConnState) -> &'static str {
    match state {
        ConnState::Down => "down",
        ConnState::Connecting => "connecting",
        ConnState::Up => "up",
        ConnState::Disconnecting => "disconnecting",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(
            [0, 1023, 1024, 1536 * 1024, u64::MAX].map(bytes),
            ["0 B", "1023 B", "1.0 KiB", "1.5 MiB", "16777216.0 TiB"]
        );
    }
}
