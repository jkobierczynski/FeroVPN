//! What a change does, in words. Secrets are never part of it.

use crate::check::{Field, PeerField};
use crate::profile::Draft;
use crate::t;
use crate::text::clean;
use crate::wireguard::{Secret, WgPeer};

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

    let no_peers = Vec::new();
    let old_peers = old.map_or(&no_peers, |old| &old.wireguard.peers);
    let new_peers = &new.wireguard.peers;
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
    for peer in old_peers {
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
}

impl Value {
    fn shown(&self, new: bool) -> Option<String> {
        match self {
            Value::Text(text) if text.is_empty() => None,
            Value::Text(text) => Some(clean(text)),
            Value::Secret(Secret::None) => None,
            Value::Secret(_) if new => Some(t!("secret-new")),
            Value::Secret(_) => Some(t!("secret-hidden")),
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
    let profile = &draft.wireguard;
    let number =
        |number: Option<u32>| Value::Text(number.map(|n| n.to_string()).unwrap_or_default());
    let dns = profile.dns.iter().map(ToString::to_string).chain(profile.dns_search.iter().cloned());
    vec![
        (Field::Name.label(), Value::Text(draft.name.clone())),
        (Field::Interface.label(), Value::Text(profile.interface.clone())),
        (Field::PrivateKey.label(), Value::Secret(profile.private_key.clone())),
        (Field::Addresses.label(), Value::Text(join(&profile.addresses))),
        (Field::Dns.label(), Value::Text(dns.collect::<Vec<_>>().join(", "))),
        (Field::ListenPort.label(), number(profile.listen_port.map(u32::from))),
        (Field::Mtu.label(), number(profile.mtu)),
        (Field::FirewallMark.label(), number(profile.firewall_mark)),
        (t!("field-routes"), Value::Text(yes_no(profile.routes))),
        (t!("field-autoconnect"), Value::Text(yes_no(draft.autoconnect))),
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

    #[test]
    fn only_differences_and_no_secrets() {
        let text = "[Interface]\nPrivateKey = +H8vNQZtXqbpjcfzKTes7LbAB0HRzbimp6+tR2sj9Hg=\n\
                    Address = 10.0.0.2/24\n[Peer]\n\
                    PublicKey = kfyaOhgr8EVrkwvLlTuQgHITHieKfM5mPrtxLW4anW0=\nAllowedIPs = 10.0.0.0/8";
        let mut old = parse(text, "a").draft;
        old.wireguard.peers[0].stored_as = old.wireguard.peers[0].public_key;
        assert_eq!(differences(Some(&old), &old), []);

        let mut new = old.clone();
        new.wireguard.mtu = Some(1300);
        new.wireguard.private_key = Secret::Known(SecretKey::generate_private());
        new.wireguard.peers[0].preshared_key = Secret::Known(SecretKey::generate_preshared());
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

        new.wireguard.peers.clear();
        assert_eq!(differences(Some(&old), &new).last().unwrap().new, None);

        let all = format!("{:?}", differences(None, &old));
        assert!(all.contains("10.0.0.2/24") && !all.contains("+H8vNQ"), "{all}");
    }
}
