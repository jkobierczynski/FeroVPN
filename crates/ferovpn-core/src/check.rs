//! Checks before saving. Errors block saving, warnings do not.

use std::collections::HashMap;
use std::fmt;

use ipnet::IpNet;

use crate::profile::{Draft, LocalNetwork, Profile, ProfileEntry, ProfileId};
use crate::t;
use crate::wireguard::{Secret, WgProfile, is_interface_name};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Error,
    Warning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Name,
    Interface,
    PrivateKey,
    Addresses,
    Dns,
    ListenPort,
    Mtu,
    FirewallMark,
    /// The peer's position, counted from zero.
    Peer(usize, PeerField),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerField {
    PublicKey,
    AllowedIps,
    Endpoint,
    PresharedKey,
    Keepalive,
}

impl Field {
    /// The name without the peer that it belongs to.
    pub fn label(self) -> String {
        match self {
            Field::Name => t!("field-name"),
            Field::Interface => t!("field-interface"),
            Field::PrivateKey => t!("field-private-key"),
            Field::Addresses => t!("field-addresses"),
            Field::Dns => t!("field-dns"),
            Field::ListenPort => t!("field-listen-port"),
            Field::Mtu => t!("field-mtu"),
            Field::FirewallMark => t!("field-firewall-mark"),
            Field::Peer(_, PeerField::PublicKey) => t!("field-public-key"),
            Field::Peer(_, PeerField::AllowedIps) => t!("field-allowed-ips"),
            Field::Peer(_, PeerField::Endpoint) => t!("field-endpoint"),
            Field::Peer(_, PeerField::PresharedKey) => t!("field-preshared-key"),
            Field::Peer(_, PeerField::Keepalive) => t!("field-keepalive"),
        }
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Field::Peer(index, _) = self {
            write!(f, "{}, ", t!("peer-number", number = index + 1))?;
        }
        f.write_str(&self.label())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub level: Level,
    pub field: Option<Field>,
    /// The line of an imported file.
    pub line: Option<usize>,
    pub message: String,
}

impl Finding {
    pub fn error(field: impl Into<Option<Field>>, message: String) -> Self {
        Self { level: Level::Error, field: field.into(), line: None, message }
    }

    pub fn warning(field: impl Into<Option<Field>>, message: String) -> Self {
        Self { level: Level::Warning, ..Self::error(field, message) }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(line) = self.line {
            write!(f, "{}: ", t!("line-number", number = line))?;
        }
        if let Some(field) = self.field {
            write!(f, "{field}: ")?;
        }
        f.write_str(&self.message)
    }
}

pub fn has_errors(findings: &[Finding]) -> bool {
    findings.iter().any(|finding| finding.level == Level::Error)
}

/// What a profile is checked against.
#[derive(Debug, Clone, Copy, Default)]
pub struct Surroundings<'a> {
    pub networks: &'a [LocalNetwork],
    pub profiles: &'a [ProfileEntry],
    /// The profile being checked, which does not clash with itself.
    pub itself: Option<&'a ProfileId>,
}

pub fn check(draft: &Draft, around: Surroundings<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let others = || around.profiles.iter().filter(|entry| Some(&entry.id) != around.itself);

    if draft.name.trim().is_empty() {
        findings.push(Finding::error(Field::Name, t!("required")));
    } else if others().any(|entry| entry.name == draft.name) {
        findings.push(Finding::error(Field::Name, t!("name-taken")));
    }
    let interface = &draft.wireguard.interface;
    if interface.is_empty() {
        findings.push(Finding::error(Field::Interface, t!("required")));
    } else if !is_interface_name(interface) {
        findings.push(Finding::error(Field::Interface, t!("invalid-interface")));
    } else if let Some(other) = others().find(|entry| uses_interface(entry, interface)) {
        // Several profiles for one interface are legitimate, but not on every system: the
        // NetworkManager of Ubuntu 24.04 crashes when it stores the second one. So an
        // existing pair can be edited, and no new one can be made.
        let is_same = |entry: &ProfileEntry| {
            Some(&entry.id) == around.itself && uses_interface(entry, interface)
        };
        let message = t!("interface-shared", profile = other.name);
        findings.push(if around.profiles.iter().any(is_same) {
            Finding::warning(Field::Interface, message)
        } else {
            Finding::error(Field::Interface, message)
        });
    }
    check_interface(&draft.wireguard, &mut findings);
    check_peers(&draft.wireguard, &mut findings);
    if draft.wireguard.routes {
        check_routes(&draft.wireguard, around.networks, &mut findings);
    }
    findings
}

fn uses_interface(entry: &ProfileEntry, name: &str) -> bool {
    matches!(&entry.profile, Profile::WireGuard(wireguard) if wireguard.interface == name)
}

/// `wanted`, or the same name with the first number that no profile uses.
pub fn free_interface(wanted: &str, profiles: &[ProfileEntry]) -> String {
    let is_free = |name: &str| !profiles.iter().any(|entry| uses_interface(entry, name));
    if is_free(wanted) {
        return wanted.to_owned();
    }
    let base = wanted.trim_end_matches(|c: char| c.is_ascii_digit());
    let numbered = (1..).map(|number: u32| {
        let number = number.to_string();
        // Interface names are ASCII and have at most 15 characters.
        format!("{}{number}", &base[..base.len().min(15 - number.len())])
    });
    numbered.into_iter().find(|name| is_free(name)).expect("the numbers do not run out")
}

fn check_interface(profile: &WgProfile, findings: &mut Vec<Finding>) {
    if profile.private_key == Secret::None {
        findings.push(Finding::error(Field::PrivateKey, t!("required")));
    }
    if profile.addresses.is_empty() {
        findings.push(Finding::error(Field::Addresses, t!("required")));
    }
    let has_family =
        |v4: bool| profile.addresses.iter().any(|net| matches!(net, IpNet::V4(_)) == v4);
    // NetworkManager refuses such a profile.
    if !profile.addresses.is_empty()
        && let Some(server) = profile.dns.iter().find(|s| !has_family(s.address().is_ipv4()))
    {
        let family = if server.address().is_ipv4() { "IPv4" } else { "IPv6" };
        let message = t!("dns-without-address", server = server, family = family);
        findings.push(Finding::error(Field::Dns, message));
    }
}

fn check_peers(profile: &WgProfile, findings: &mut Vec<Finding>) {
    if profile.peers.is_empty() {
        findings.push(Finding::error(None, t!("no-peers")));
    }
    let own_key = profile.private_key.known().map(|key| key.public());
    let mut keys = HashMap::new();
    let mut seen: Vec<(usize, IpNet)> = Vec::new();
    for (index, peer) in profile.peers.iter().enumerate() {
        let field = |field| Field::Peer(index, field);
        match peer.public_key {
            None => findings.push(Finding::error(field(PeerField::PublicKey), t!("required"))),
            Some(key) => {
                if own_key == Some(key) {
                    let message = t!("own-key-as-peer");
                    findings.push(Finding::error(field(PeerField::PublicKey), message));
                }
                if let Some(first) = keys.insert(key, index) {
                    let message = t!("peer-key-repeated", number = first + 1);
                    findings.push(Finding::error(field(PeerField::PublicKey), message));
                }
            }
        }
        if peer.allowed_ips.is_empty() {
            findings.push(Finding::error(field(PeerField::AllowedIps), t!("required")));
        }
        for net in peer.allowed_ips.iter().map(IpNet::trunc) {
            for (other, taken) in seen.iter().filter(|(other, _)| *other != index) {
                if net == *taken {
                    let message = t!("range-repeated", net = net, number = other + 1);
                    findings.push(Finding::error(field(PeerField::AllowedIps), message));
                } else if overlap(&net, taken) {
                    let message =
                        t!("range-overlaps", net = net, other = taken, number = other + 1);
                    findings.push(Finding::warning(field(PeerField::AllowedIps), message));
                }
            }
            seen.push((index, net));
        }
    }
}

fn check_routes(profile: &WgProfile, networks: &[LocalNetwork], findings: &mut Vec<Finding>) {
    let mut full_tunnel = false;
    for (index, peer) in profile.peers.iter().enumerate() {
        for net in peer.allowed_ips.iter().map(IpNet::trunc) {
            if net.prefix_len() == 0 {
                full_tunnel = true;
                continue;
            }
            let own = |network: &&LocalNetwork| network.interface == profile.interface;
            if let Some(network) =
                networks.iter().filter(|n| !own(n)).find(|n| overlap(&net, &n.net))
            {
                let message = t!(
                    "route-overlaps-local",
                    net = net,
                    local = network.net.trunc(),
                    interface = network.interface
                );
                findings.push(Finding::warning(Field::Peer(index, PeerField::AllowedIps), message));
            }
        }
    }
    if full_tunnel && profile.dns.is_empty() {
        findings.push(Finding::warning(Field::Dns, t!("full-tunnel-without-dns")));
    }
}

fn overlap(a: &IpNet, b: &IpNet) -> bool {
    a.contains(b) || b.contains(a)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::key::SecretKey;
    use crate::profile::RawSettings;
    use crate::wireguard::WgPeer;

    fn peer(allowed: &[&str]) -> WgPeer {
        WgPeer {
            public_key: Some(SecretKey::generate_private().public()),
            allowed_ips: allowed.iter().map(|net| net.parse().unwrap()).collect(),
            ..WgPeer::default()
        }
    }

    fn draft(peers: &[&[&str]]) -> Draft {
        Draft {
            name: "home".into(),
            autoconnect: false,
            wireguard: WgProfile {
                interface: "wg0".into(),
                private_key: Secret::Known(SecretKey::generate_private()),
                addresses: vec!["10.0.0.2/24".parse().unwrap()],
                peers: peers.iter().map(|allowed| peer(allowed)).collect(),
                ..WgProfile::default()
            },
        }
    }

    fn found(draft: &Draft, around: Surroundings<'_>) -> Vec<(Level, Option<Field>)> {
        check(draft, around).into_iter().map(|finding| (finding.level, finding.field)).collect()
    }

    fn alone(draft: &Draft) -> Vec<(Level, Option<Field>)> {
        found(draft, Surroundings::default())
    }

    use Level::{Error, Warning};
    use PeerField::{AllowedIps, PublicKey};

    #[test]
    fn a_good_profile_has_no_findings() {
        assert_eq!(alone(&draft(&[&["10.0.0.0/24"], &["10.0.1.0/24"]])), []);
    }

    #[test]
    fn required_fields() {
        let empty = Draft {
            name: " ".into(),
            autoconnect: false,
            wireguard: WgProfile { peers: vec![WgPeer::default()], ..WgProfile::default() },
        };
        let fields = [
            Field::Name,
            Field::Interface,
            Field::PrivateKey,
            Field::Addresses,
            Field::Peer(0, PublicKey),
            Field::Peer(0, AllowedIps),
        ];
        assert_eq!(alone(&empty), fields.map(|field| (Error, Some(field))));
        assert_eq!(alone(&draft(&[])), [(Error, None)]);
    }

    #[test]
    fn ranges_of_two_peers() {
        let on_second = Some(Field::Peer(1, AllowedIps));
        // The bits after the prefix do not matter.
        assert_eq!(alone(&draft(&[&["10.0.0.0/8"], &["10.1.0.0/8"]])), [(Error, on_second)]);
        assert_eq!(alone(&draft(&[&["10.0.0.0/8"], &["10.1.0.0/16"]])), [(Warning, on_second)]);
        assert_eq!(alone(&draft(&[&["10.0.0.0/8", "10.1.0.0/16"]])), []);
    }

    #[test]
    fn mistaken_keys() {
        let mut profile = draft(&[&["10.0.0.0/24"], &["10.0.1.0/24"]]);
        let own = profile.wireguard.private_key.known().unwrap().public();
        profile.wireguard.peers[0].public_key = Some(own);
        profile.wireguard.peers[1].public_key = Some(own);
        let errors = [0, 1, 1].map(|peer| (Error, Some(Field::Peer(peer, PublicKey))));
        assert_eq!(alone(&profile), errors);
    }

    #[test]
    fn routes_over_the_local_network() {
        let networks =
            [LocalNetwork { interface: "eth0".into(), net: "192.168.1.7/24".parse().unwrap() }];
        let around = Surroundings { networks: &networks, ..Surroundings::default() };
        let mut profile = draft(&[&["192.168.0.0/16"]]);
        assert_eq!(found(&profile, around), [(Warning, Some(Field::Peer(0, AllowedIps)))]);
        profile.wireguard.routes = false;
        assert_eq!(found(&profile, around), []);
    }

    #[test]
    fn dns() {
        let mut profile = draft(&[&["0.0.0.0/0"]]);
        assert_eq!(alone(&profile), [(Warning, Some(Field::Dns))]);
        profile.wireguard.dns = vec!["10.0.0.1".parse().unwrap()];
        assert_eq!(alone(&profile), []);
        profile.wireguard.dns = vec!["fd00::1".parse().unwrap()];
        assert_eq!(alone(&profile), [(Error, Some(Field::Dns))]);
    }

    #[test]
    fn clashes_with_other_profiles() {
        let profile = draft(&[&["10.0.0.0/24"]]);
        let existing = [ProfileEntry {
            id: ProfileId("1".into()),
            name: "home".into(),
            autoconnect: false,
            profile: Profile::WireGuard(profile.wireguard.clone()),
            problem: None,
            raw: RawSettings(Arc::new(())),
        }];
        let around = Surroundings { profiles: &existing, ..Surroundings::default() };
        let expected = [(Error, Some(Field::Name)), (Error, Some(Field::Interface))];
        assert_eq!(found(&profile, around), expected);
        let itself = Some(&existing[0].id);
        assert_eq!(found(&profile, Surroundings { itself, ..around }), []);

        // Another program made a second profile for the interface.
        let second = ProfileEntry {
            id: ProfileId("2".into()),
            name: "second".into(),
            ..existing[0].clone()
        };
        let pair = [existing[0].clone(), second];
        let around = Surroundings { profiles: &pair, itself, ..Surroundings::default() };
        assert_eq!(found(&profile, around), [(Warning, Some(Field::Interface))]);

        assert_eq!(free_interface("wg0", &existing), "wg1");
        assert_eq!(free_interface("wg7", &existing), "wg7");
    }
}
