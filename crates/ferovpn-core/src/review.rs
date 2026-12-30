//! What a change does, in words. Secrets are never part of it.

use crate::check::{Field, PeerField};
use crate::openvpn::{Auth, Keeper, OvpnProfile, Password, SharedKey};
use crate::profile::{Config, Draft};
use crate::t;
use crate::text::clean;
use crate::wireguard::{Secret, WgPeer, WgProfile};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    pub setting: String,
    /// `None` if it was not set.
    pub old: Option<String>,
    pub new: Option<String>,
}

/// Compares two versions, or lists everything in a new profile.
pub fn differences(old: Option<&Draft>, new: &Draft) -> Vec<Difference> {
    let old_values = old.map(values).unwrap_or_default();
    let new_values = values(new);
    let mut result = Vec::new();
    for (field, value) in &new_values {
        let before = old_values.iter().find(|(other, _)| other == field).map(|(_, value)| value);
        if before != Some(value) {
            push(&mut result, field.to_string(), before, Some(value));
        }
    }

    let peers = |draft: &Draft| match &draft.config {
        Config::WireGuard(profile) => profile.peers.clone(),
        Config::OpenVpn(_) => Vec::new(),
    };
    let old_peers = old.map(peers).unwrap_or_default();
    let new_peers = peers(new);
    for (index, peer) in new_peers.iter().enumerate() {
        let before = old_peers
            .iter()
            .find(|old| peer.stored_as.is_some() && old.stored_as == peer.stored_as);
        let before = before.map(|before| peer_values(index, before)).unwrap_or_default();
        for (field, value) in peer_values(index, peer) {
            let before = before.iter().find(|(other, _)| *other == field).map(|(_, value)| value);
            if before != Some(&value) {
                push(&mut result, field.to_string(), before, Some(&value));
            }
        }
    }
    for peer in &old_peers {
        if !new_peers.iter().any(|new| new.stored_as == peer.stored_as) {
            let key = peer.public_key.map(|key| key.to_string());
            result.push(Difference { setting: t!("peer-removed"), old: key, new: None });
        }
    }
    result
}

#[derive(PartialEq)]
enum Value {
    Text(String),
    Secret(Secret),
    Password(Field, Password),
}

impl Value {
    fn shown(&self, new: bool) -> Option<String> {
        match self {
            Value::Text(text) if text.is_empty() => None,
            Value::Text(text) => Some(clean(text)),
            Value::Secret(Secret::None) => None,
            Value::Secret(_) if new => Some(t!("secret-new")),
            Value::Secret(_) => Some(t!("secret-hidden")),
            Value::Password(_, Password::Stored(_)) if new => Some(t!("password-stored-new")),
            Value::Password(field, other) => Some(password(*field, other)),
        }
    }
}

fn push(result: &mut Vec<Difference>, setting: String, old: Option<&Value>, new: Option<&Value>) {
    let old = old.and_then(|value| value.shown(false));
    let new = new.and_then(|value| value.shown(true));
    if old.is_some() || new.is_some() {
        result.push(Difference { setting, old, new });
    }
}

fn values(draft: &Draft) -> Vec<(String, Value)> {
    let mut values = vec![(Field::Name.label(), Value::Text(draft.name.clone()))];
    values.extend(match &draft.config {
        Config::WireGuard(profile) => wireguard_values(profile),
        Config::OpenVpn(profile) => {
            let value = |(field, text)| match field {
                Field::Password => {
                    (field.label(), Value::Password(field, profile.password.clone()))
                }
                Field::KeyPassword => {
                    (field.label(), Value::Password(field, profile.key_password.clone()))
                }
                _ => (field.label(), Value::Text(text)),
            };
            openvpn_values(profile).into_iter().map(value).collect()
        }
    });
    values.push((t!("field-autoconnect"), Value::Text(yes_no(draft.autoconnect))));
    values
}

/// The settings that mean something with this authentication type, as text. Something
/// that is not set is empty.
pub fn openvpn_values(profile: &OvpnProfile) -> Vec<(Field, String)> {
    fn text<T: ToString>(value: &Option<T>) -> String {
        value.as_ref().map(T::to_string).unwrap_or_default()
    }
    let shared = |key: &SharedKey| match (&key.file, key.direction) {
        (Some(file), Some(direction)) => {
            t!("key-with-direction", file = file, direction = direction)
        }
        (file, _) => text(file),
    };
    let auth = profile.auth;
    let protocol = if profile.tcp { "TCP" } else { "UDP" };
    let mut values = vec![
        (Field::Gateways, join(&profile.gateways)),
        (Field::Port, text(&profile.port)),
        (Field::Protocol, protocol.to_owned()),
        (Field::Authentication, auth.to_string()),
    ];
    if auth.has_password() {
        values.push((Field::User, profile.user.clone()));
        values.push((Field::Password, password(Field::Password, &profile.password)));
        let code = profile.code.as_ref().map(|code| match code.text.is_empty() {
            true => yes_no(true),
            false => t!("code-with-text", text = code.text),
        });
        values.push((Field::OneTimeCode, code.unwrap_or_default()));
    }
    if auth != Auth::StaticKey {
        values.push((Field::Ca, text(&profile.ca)));
    }
    if auth.has_certificate() {
        values.push((Field::Certificate, text(&profile.certificate)));
        values.push((Field::Key, text(&profile.key)));
        let state = password(Field::KeyPassword, &profile.key_password);
        values.push((Field::KeyPassword, state));
    }
    if auth == Auth::StaticKey {
        values.push((Field::StaticKey, shared(&profile.static_key)));
    } else {
        values.push((Field::TlsKind, profile.tls_kind.to_string()));
        if profile.tls_kind != crate::openvpn::TlsKind::None {
            values.push((Field::TlsKey, shared(&profile.tls_key)));
        }
        values.push((Field::DataCiphers, profile.data_ciphers.join(", ")));
    }
    values.extend([
        (Field::Cipher, profile.cipher.clone()),
        (Field::Digest, profile.digest.clone()),
        (Field::Compression, profile.compression.to_string()),
        (Field::Mtu, text(&profile.mtu)),
    ]);
    if auth != Auth::StaticKey {
        values.push((Field::ServerCertificate, yes_no(profile.server_certificate)));
        values.push((Field::ServerName, text(&profile.server_name)));
    }
    values.push((Field::AllTraffic, yes_no(profile.all_traffic)));
    values.push((Field::ExtraRoutes, join(&profile.routes)));
    let options = profile.options.iter().map(|(name, value)| format!("{name} {value}"));
    let files = profile.option_files.iter().map(|(name, file)| format!("{name} {file}"));
    values.push((Field::OtherOptions, options.chain(files).collect::<Vec<_>>().join(", ")));
    values
}

/// What happens to a password, not the password itself.
pub fn password(field: Field, password: &Password) -> String {
    match password {
        // Many keys have no password, and then nothing is asked.
        Password::Ask if field == Field::KeyPassword => t!("key-password-ask"),
        Password::Ask => t!("password-ask"),
        Password::Stored(_) | Password::Kept(Keeper::System) => t!("password-stored"),
        Password::Kept(Keeper::Keyring) => t!("password-keyring"),
        Password::Kept(Keeper::NotRequired) => t!("password-not-required"),
        Password::Kept(Keeper::FirstAnswer) => t!("password-first-answer"),
    }
}

fn wireguard_values(profile: &WgProfile) -> Vec<(String, Value)> {
    let number =
        |number: Option<u32>| Value::Text(number.map(|n| n.to_string()).unwrap_or_default());
    let dns = profile.dns.iter().map(ToString::to_string).chain(profile.dns_search.iter().cloned());
    vec![
        (Field::Interface.label(), Value::Text(profile.interface.clone())),
        (Field::PrivateKey.label(), Value::Secret(profile.private_key.clone())),
        (Field::Addresses.label(), Value::Text(join(&profile.addresses))),
        (Field::Dns.label(), Value::Text(dns.collect::<Vec<_>>().join(", "))),
        (Field::ListenPort.label(), number(profile.listen_port.map(u32::from))),
        (Field::Mtu.label(), number(profile.mtu)),
        (Field::FirewallMark.label(), number(profile.firewall_mark)),
        (t!("field-routes"), Value::Text(yes_no(profile.routes))),
    ]
}

fn peer_values(index: usize, peer: &WgPeer) -> Vec<(Field, Value)> {
    let text = |text: Option<String>| Value::Text(text.unwrap_or_default());
    let keepalive = (peer.keepalive != 0).then(|| t!("seconds", number = peer.keepalive));
    vec![
        (PeerField::PublicKey, text(peer.public_key.map(|key| key.to_string()))),
        (PeerField::Endpoint, text(peer.endpoint.as_ref().map(|e| e.to_string()))),
        (PeerField::AllowedIps, Value::Text(join(&peer.allowed_ips))),
        (PeerField::PresharedKey, Value::Secret(peer.preshared_key.clone())),
        (PeerField::Keepalive, text(keepalive)),
    ]
    .into_iter()
    .map(|(field, value)| (Field::Peer(index, field), value))
    .collect()
}

pub fn yes_no(value: bool) -> String {
    if value { t!("yes") } else { t!("no") }
}

pub fn join<T: ToString>(items: &[T]) -> String {
    items.iter().map(T::to_string).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::parse;
    use crate::key::SecretKey;

    fn wireguard(draft: &mut Draft) -> &mut WgProfile {
        let Config::WireGuard(profile) = &mut draft.config else { panic!() };
        profile
    }

    #[test]
    fn a_password_is_never_shown() {
        let config = Config::OpenVpn(OvpnProfile::default().into());
        let old = Draft { name: "x".into(), autoconnect: false, config };
        let mut new = old.clone();
        let Config::OpenVpn(profile) = &mut new.config else { panic!() };
        profile.password = Password::Stored("hunter2".to_owned().into());
        let found = differences(Some(&old), &new);
        assert_eq!(found.len(), 1);
        assert!(found[0].setting == "Password" && !format!("{found:?}").contains("hunter2"));

        // A different password is a change, though both look the same.
        let old = new.clone();
        let Config::OpenVpn(profile) = &mut new.config else { panic!() };
        profile.password = Password::Stored("hunter3".to_owned().into());
        assert_eq!(differences(Some(&old), &new).len(), 1);
    }

    #[test]
    fn only_differences_and_no_secrets() {
        let text = "[Interface]\nPrivateKey = +H8vNQZtXqbpjcfzKTes7LbAB0HRzbimp6+tR2sj9Hg=\n\
                    Address = 10.0.0.2/24\n[Peer]\n\
                    PublicKey = kfyaOhgr8EVrkwvLlTuQgHITHieKfM5mPrtxLW4anW0=\nAllowedIPs = 10.0.0.0/8";
        let mut old = parse(text, "a").draft;
        let peers = &mut wireguard(&mut old).peers;
        peers[0].stored_as = peers[0].public_key;
        assert_eq!(differences(Some(&old), &old), []);

        let mut new = old.clone();
        wireguard(&mut new).mtu = Some(1300);
        wireguard(&mut new).private_key = Secret::Known(SecretKey::generate_private());
        wireguard(&mut new).peers[0].preshared_key = Secret::Known(SecretKey::generate_preshared());
        let found: Vec<_> = differences(Some(&old), &new)
            .into_iter()
            .map(|d| (d.setting, d.old.is_some(), d.new.is_some()))
            .collect();
        let expected = [
            ("Private key", true, true),
            ("MTU", false, true),
            ("Peer 1, Preshared key", false, true),
        ];
        assert_eq!(found, expected.map(|(name, old, new)| (name.to_owned(), old, new)));

        wireguard(&mut new).peers.clear();
        assert_eq!(differences(Some(&old), &new).last().unwrap().new, None);

        let all = format!("{:?}", differences(None, &old));
        assert!(all.contains("10.0.0.2/24") && !all.contains("+H8vNQ"), "{all}");
    }
}
