//! WireGuard profiles in NetworkManager's form.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use ferovpn_core::key::SecretKey;
use ferovpn_core::profile::Draft;
use ferovpn_core::wireguard::{DnsServer, Secret, WgPeer, WgProfile};
use ipnet::IpNet;
use zbus::wire::{OwnedVariant, Variant};

use crate::edit::Edit;
use crate::settings::{Section, Settings, public_key};

#[derive(Clone, Copy, PartialEq)]
enum Family {
    V4,
    V6,
}

impl Family {
    const BOTH: [Family; 2] = [Family::V4, Family::V6];

    fn section(self) -> &'static str {
        match self {
            Family::V4 => "ipv4",
            Family::V6 => "ipv6",
        }
    }

    fn has(self, address: IpAddr) -> bool {
        address.is_ipv4() == (self == Family::V4)
    }

    fn addresses(self, profile: &WgProfile) -> Vec<IpNet> {
        profile.addresses.iter().filter(|net| self.has(net.addr())).copied().collect()
    }

    fn dns(self, profile: &WgProfile) -> Vec<DnsServer> {
        profile.dns.iter().filter(|server| self.has(server.address())).cloned().collect()
    }

    /// Search domains count for the whole system, so one family holds them all.
    fn search(self, profile: &WgProfile) -> &[String] {
        let holder = if Family::V4.addresses(profile).is_empty() { Family::V6 } else { Family::V4 };
        if self == holder { &profile.dns_search } else { &[] }
    }
}

/// Reads a profile. `None` if it holds something that this version cannot show, and
/// so could not edit without harm.
pub(crate) fn from_settings(settings: &Settings) -> Option<WgProfile> {
    let number = |key| -> Option<u32> { settings.get("wireguard", key)?.downcast_ref().ok() };
    let mut profile = WgProfile {
        interface: settings.get_str("connection", "interface-name").unwrap_or_default().to_owned(),
        // `GetSettings` never says whether there is a key, but every profile needs one.
        private_key: secret(settings.get("wireguard", "private-key"), true)?,
        listen_port: number("listen-port").and_then(|n| n.try_into().ok()).filter(|n| *n != 0),
        mtu: number("mtu").filter(|n| *n != 0),
        firewall_mark: number("fwmark").filter(|n| *n != 0),
        routes: settings
            .get("wireguard", "peer-routes")
            .and_then(|value| value.downcast_ref().ok())
            .unwrap_or(true),
        ..WgProfile::default()
    };
    for family in Family::BOTH {
        let section = family.section();
        for address in dicts(settings.get(section, "address-data")) {
            let ip = string(&address, "address")?.parse().ok()?;
            let prefix: u32 = address.get("prefix")?.downcast_ref().ok()?;
            profile.addresses.push(IpNet::new(ip, prefix.try_into().ok()?).ok()?);
        }
        profile.dns.extend(dns_servers(settings, family)?);
        for domain in strings(settings.get(section, "dns-search")) {
            if !profile.dns_search.contains(&domain) {
                profile.dns_search.push(domain);
            }
        }
    }
    for peer in settings.peers() {
        let key = public_key(&peer)?.parse().ok()?;
        let has_preshared = peer.contains_key("preshared-key-flags");
        profile.peers.push(WgPeer {
            public_key: Some(key),
            allowed_ips: strings(peer.get("allowed-ips"))
                .iter()
                .map(|net| ferovpn_core::wireguard::parse_net(net).ok())
                .collect::<Option<_>>()?,
            endpoint: match string(&peer, "endpoint") {
                Some(endpoint) => Some(endpoint.parse().ok()?),
                None => None,
            },
            preshared_key: secret(peer.get("preshared-key"), has_preshared)?,
            keepalive: peer
                .get("persistent-keepalive")
                .and_then(|value| value.downcast_ref::<u32>().ok())
                .map_or(Some(0), |seconds| seconds.try_into().ok())?,
            stored_as: Some(key),
        });
    }
    Some(profile)
}

fn secret(value: Option<&OwnedVariant>, expected: bool) -> Option<Secret> {
    Some(match value.and_then(|value| value.downcast_ref::<&str>().ok()) {
        Some(key) if !key.is_empty() => Secret::Known(key.parse().ok()?),
        _ if expected => Secret::Hidden,
        _ => Secret::None,
    })
}

fn dns_servers(settings: &Settings, family: Family) -> Option<Vec<DnsServer>> {
    let section = family.section();
    if let Some(servers) = settings.get(section, "dns-data") {
        return strings(Some(servers)).iter().map(|server| server.parse().ok()).collect();
    }
    // NetworkManager before 1.42 has the old form only.
    let Some(servers) = settings.get(section, "dns").cloned() else { return Some(Vec::new()) };
    let addresses: Vec<IpAddr> = match family {
        Family::V4 => {
            let servers = Vec::<u32>::try_from(servers).ok()?;
            servers.into_iter().map(|address| address.to_ne_bytes().into()).collect()
        }
        Family::V6 => Vec::<Vec<u8>>::try_from(servers)
            .ok()?
            .into_iter()
            .map(|bytes| Some(<[u8; 16]>::try_from(bytes).ok()?.into()))
            .collect::<Option<_>>()?,
    };
    Some(addresses.into_iter().map(DnsServer::from).collect())
}

/// A complete new profile.
pub(crate) fn new_settings(draft: &Draft, profile: &WgProfile, uuid: &str) -> Settings {
    let mut settings = Settings::default();
    let connection = settings.section_mut("connection");
    connection.insert("uuid".to_owned(), value(uuid));
    connection.insert("type".to_owned(), value("wireguard"));
    connection.insert("autoconnect".to_owned(), value(draft.autoconnect));
    for family in Family::BOTH {
        let section = settings.section_mut(family.section());
        section.insert("method".to_owned(), value("disabled"));
    }
    let nothing = WgProfile::default();
    let empty = Draft { name: String::new(), ..draft.clone() };
    for edit in edits(&settings, (&empty, &nothing), (draft, profile)) {
        edit.apply(&mut settings).expect("these edits fit a new profile");
    }
    settings
}

/// What has to change in `settings` to turn `old` into `new`, and nothing more.
pub(crate) fn edits(
    settings: &Settings,
    (old_draft, old): (&Draft, &WgProfile),
    (new_draft, new): (&Draft, &WgProfile),
) -> Vec<Edit> {
    let mut edits = Edits(common_edits(old_draft, new_draft));
    if old.interface != new.interface {
        edits.set("connection", "interface-name", value(new.interface.as_str()));
    }
    if let Some(key) = changed_secret(&old.private_key, &new.private_key) {
        edits.set("wireguard", "private-key", secret_value(key));
    }
    let number = |n: Option<u32>| n.map(value);
    let (old_port, new_port) = (old.listen_port.map(u32::from), new.listen_port.map(u32::from));
    for (key, old, new) in [
        ("listen-port", old_port, new_port),
        ("mtu", old.mtu, new.mtu),
        ("fwmark", old.firewall_mark, new.firewall_mark),
    ] {
        if old != new {
            edits.set_or_unset("wireguard", key, number(new));
        }
    }
    if old.routes != new.routes {
        edits.set_or_unset("wireguard", "peer-routes", (!new.routes).then(|| value(false)));
    }
    for family in Family::BOTH {
        address_edits(settings, family, old, new, &mut edits);
    }
    peer_edits(old, new, &mut edits);
    edits.0
}

/// Changes that every type of profile can have.
pub(crate) fn common_edits(old: &Draft, new: &Draft) -> Vec<Edit> {
    let mut edits = Edits(Vec::new());
    if old.name != new.name {
        edits.set("connection", "id", value(new.name.as_str()));
    }
    if old.autoconnect != new.autoconnect {
        edits.set("connection", "autoconnect", value(new.autoconnect));
    }
    edits.0
}

fn address_edits(
    settings: &Settings,
    family: Family,
    old: &WgProfile,
    new: &WgProfile,
    edits: &mut Edits,
) {
    let section = family.section();
    let addresses = family.addresses(new);
    if family.addresses(old) != addresses {
        let data: Vec<Section> = addresses
            .iter()
            .map(|net| {
                Section::from([
                    ("address".to_owned(), value(net.addr().to_string())),
                    ("prefix".to_owned(), value(u32::from(net.prefix_len()))),
                ])
            })
            .collect();
        let method = settings.get_str(section, "method").unwrap_or("auto");
        let none_left = data.is_empty();
        edits.set(section, "address-data", value(data));
        if none_left {
            if method == "manual" {
                edits.unset(section, "gateway");
                edits.set(section, "method", value("disabled"));
            }
        } else if !matches!(method, "manual" | "auto") {
            edits.set(section, "method", value("manual"));
        }
    }
    let dns = family.dns(new);
    if family.dns(old) != dns {
        if dns.is_empty() {
            edits.unset(section, "dns-data");
        } else if dns.iter().all(DnsServer::is_plain) {
            // Every version knows the old form, 1.36 no other.
            edits.set(section, "dns", old_dns_form(&dns));
        } else {
            let servers: Vec<_> = dns.iter().map(DnsServer::to_string).collect();
            edits.set(section, "dns-data", value(servers));
        }
    }
    let search = family.search(new);
    let moved = Family::V4.addresses(old).is_empty() != Family::V4.addresses(new).is_empty();
    if (old.dns_search != new.dns_search || moved)
        && strings(settings.get(section, "dns-search")) != search
    {
        // NetworkManager 1.36 always reports a list, so removing the setting would look
        // like a difference afterwards.
        edits.set(section, "dns-search", value(search.to_vec()));
    }
}

fn peer_edits(old: &WgProfile, new: &WgProfile, edits: &mut Edits) {
    let kept = |peer: &WgPeer| new.peers.iter().any(|new| new.stored_as == peer.stored_as);
    for peer in old.peers.iter().filter(|peer| !kept(peer)) {
        if let Some(key) = peer.stored_as {
            edits.0.push(Edit::RemovePeer { public_key: key.to_string() });
        }
    }
    let mut new_keys = BTreeMap::new();
    let mut added = Vec::new();
    for peer in &new.peers {
        let Some(key) = peer.public_key else { continue };
        let before =
            old.peers.iter().find(|old| old.stored_as.is_some() && old.stored_as == peer.stored_as);
        match before {
            Some(before) => {
                let id = before.stored_as.unwrap_or(key).to_string();
                for (name, value) in peer_changes(before, peer) {
                    let (public_key, key) = (id.clone(), name.to_owned());
                    edits.0.push(match value {
                        Some(value) => Edit::SetPeer { public_key, key, value },
                        None => Edit::UnsetPeer { public_key, key },
                    });
                }
                if before.public_key != peer.public_key {
                    new_keys.insert(id, key.to_string());
                }
            }
            None => {
                let fields = peer_changes(&WgPeer::default(), peer).into_iter();
                let peer = fields.filter_map(|(k, v)| Some((k.to_owned(), v?))).collect();
                added.push(Edit::AddPeer { public_key: key.to_string(), peer });
            }
        }
    }
    if !new_keys.is_empty() {
        edits.0.push(Edit::RenamePeers { new_keys });
    }
    edits.0.extend(added);
}

fn peer_changes(old: &WgPeer, new: &WgPeer) -> Vec<(&'static str, Option<OwnedVariant>)> {
    let mut changes = Vec::new();
    if old.allowed_ips != new.allowed_ips {
        let nets: Vec<_> = new.allowed_ips.iter().map(IpNet::to_string).collect();
        changes.push(("allowed-ips", Some(value(nets))));
    }
    if old.endpoint != new.endpoint {
        changes.push(("endpoint", new.endpoint.as_ref().map(|e| value(e.to_string()))));
    }
    if old.keepalive != new.keepalive {
        let seconds = (new.keepalive != 0).then(|| value(u32::from(new.keepalive)));
        changes.push(("persistent-keepalive", seconds));
    }
    if old.preshared_key != Secret::None && new.preshared_key == Secret::None {
        changes.push(("preshared-key", None));
        changes.push(("preshared-key-flags", None));
    } else if let Some(key) = changed_secret(&old.preshared_key, &new.preshared_key) {
        changes.push(("preshared-key", Some(secret_value(key))));
        // Without flags NetworkManager ignores the key. An existing key keeps its own.
        if old.preshared_key == Secret::None {
            changes.push(("preshared-key-flags", Some(value(0u32))));
        }
    }
    changes
}

fn changed_secret<'a>(old: &Secret, new: &'a Secret) -> Option<&'a SecretKey> {
    new.known().filter(|_| old != new)
}

struct Edits(Vec<Edit>);

impl Edits {
    fn set(&mut self, section: &str, key: &str, value: OwnedVariant) {
        self.0.push(Edit::Set { section: section.to_owned(), key: key.to_owned(), value });
    }

    fn unset(&mut self, section: &str, key: &str) {
        self.0.push(Edit::Unset { section: section.to_owned(), key: key.to_owned() });
    }

    fn set_or_unset(&mut self, section: &str, key: &str, value: Option<OwnedVariant>) {
        match value {
            Some(value) => self.set(section, key, value),
            None => self.unset(section, key),
        }
    }
}

fn old_dns_form(servers: &[DnsServer]) -> OwnedVariant {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for server in servers {
        match server.address() {
            IpAddr::V4(address) => v4.push(u32::from_ne_bytes(address.octets())),
            IpAddr::V6(address) => v6.push(Ipv6Addr::octets(&address).to_vec()),
        }
    }
    if v6.is_empty() { value(v4) } else { value(v6) }
}

pub(crate) fn value<'a>(value: impl Into<Variant<'a>>) -> OwnedVariant {
    value.into().try_into_owned().expect("settings hold no fds")
}

fn secret_value(key: &SecretKey) -> OwnedVariant {
    value(key.expose().as_str())
}

pub(crate) fn dicts(value: Option<&OwnedVariant>) -> Vec<Section> {
    value.and_then(|value| Vec::try_from(value.clone()).ok()).unwrap_or_default()
}

pub(crate) fn string<'a>(section: &'a Section, key: &str) -> Option<&'a str> {
    section.get(key)?.downcast_ref().ok()
}

fn strings(value: Option<&OwnedVariant>) -> Vec<String> {
    value.and_then(|value| Vec::try_from(value.clone()).ok()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use ferovpn_core::key::PublicKey;
    use ferovpn_core::profile::Config;
    use proptest::prelude::*;
    use proptest::sample::subsequence;

    use super::*;

    fn draft() -> Draft {
        let config = Config::WireGuard(WgProfile::default());
        Draft { name: "x".into(), autoconnect: true, config }
    }

    fn new_settings(profile: &WgProfile) -> Settings {
        super::new_settings(&draft(), profile, "id")
    }

    fn edits(settings: &Settings, old: &WgProfile, new: &WgProfile) -> Vec<Edit> {
        super::edits(settings, (&draft(), old), (&draft(), new))
    }

    fn keys() -> &'static [PublicKey] {
        static KEYS: std::sync::OnceLock<Vec<PublicKey>> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| (0..6).map(|_| SecretKey::generate_private().public()).collect())
    }

    fn secret_or_none() -> impl Strategy<Value = Secret> {
        any::<bool>().prop_map(|there| match there {
            true => Secret::Known(SecretKey::generate_preshared()),
            false => Secret::None,
        })
    }

    fn some_of(texts: &'static [&'static str]) -> impl Strategy<Value = Vec<&'static str>> {
        subsequence(texts, 0..=texts.len())
    }

    /// Peers with different keys, each a new one or one of `stored`.
    fn peers(stored: Vec<PublicKey>) -> impl Strategy<Value = Vec<WgPeer>> {
        let origins: Vec<_> = stored.into_iter().map(Some).chain([None; 6]).collect();
        let details = (
            some_of(&["10.0.0.0/8", "fd00::/8", "10.1.2.3/32"]),
            prop::option::of(Just("vpn.example.com:1")),
            secret_or_none(),
            0..3u16,
        );
        let count = keys().len();
        (
            Just(keys().to_vec()).prop_shuffle(),
            Just(origins).prop_shuffle(),
            prop::collection::vec(details, 0..=count),
        )
            .prop_map(|(keys, origins, details)| {
                let peers = keys.into_iter().zip(origins).zip(details);
                peers
                    .map(|((key, stored_as), (nets, endpoint, preshared_key, keepalive))| WgPeer {
                        public_key: Some(key),
                        allowed_ips: nets.iter().map(|net| net.parse().unwrap()).collect(),
                        endpoint: endpoint.map(|e| e.parse().unwrap()),
                        preshared_key,
                        keepalive,
                        stored_as,
                    })
                    .collect()
            })
    }

    fn profile(stored: Vec<PublicKey>) -> impl Strategy<Value = WgProfile> {
        (
            some_of(&["10.0.0.2/24", "10.9.0.1/32", "fd00::2/64"]),
            some_of(&["10.0.0.1", "dns+tls://1.1.1.1#one.one", "fd00::1"]),
            some_of(&["corp.example", "~"]),
            (prop::option::of(1..3u16), prop::option::of(1300..1302u32)),
            (prop::option::of(1..3u32), any::<bool>()),
            peers(stored),
        )
            .prop_map(
                |(addresses, dns, search, (listen_port, mtu), (mark, routes), peers)| WgProfile {
                    interface: "wg0".into(),
                    private_key: Secret::Known(SecretKey::generate_private()),
                    addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
                    dns: dns.iter().map(|d| d.parse().unwrap()).collect(),
                    dns_search: search.iter().map(|d| d.to_string()).collect(),
                    listen_port,
                    mtu,
                    firewall_mark: mark,
                    routes,
                    peers,
                },
            )
    }

    fn two_profiles() -> impl Strategy<Value = (WgProfile, WgProfile)> {
        profile(Vec::new()).prop_flat_map(|first| {
            let stored = first.peers.iter().filter_map(|peer| peer.public_key).collect();
            (Just(first), profile(stored))
        })
    }

    /// As it reads back: every peer stored, in no particular order.
    fn stored(mut profile: WgProfile) -> WgProfile {
        profile.peers.iter_mut().for_each(|peer| peer.stored_as = peer.public_key);
        profile.peers.sort_by_key(|peer| peer.public_key.unwrap().to_string());
        profile
    }

    proptest! {
        #[test]
        fn edits_turn_one_profile_into_another((first, second) in two_profiles()) {
            let mut settings = new_settings(&first);
            let read = from_settings(&settings).unwrap();
            prop_assert_eq!(stored(read.clone()), stored(first));
            prop_assert!(edits(&settings, &read, &read).is_empty());

            for edit in edits(&settings, &read, &second) {
                edit.apply(&mut settings).unwrap();
            }
            prop_assert_eq!(stored(from_settings(&settings).unwrap()), stored(second.clone()));
            for family in Family::BOTH {
                let manual = settings.get_str(family.section(), "method") == Some("manual");
                prop_assert_eq!(manual, !family.addresses(&second).is_empty());
            }
        }
    }

    #[test]
    fn unknown_peer_fields_survive_a_new_key() {
        let peer = |key: usize, stored| WgPeer {
            public_key: Some(keys()[key]),
            stored_as: Some(keys()[stored]),
            ..WgPeer::default()
        };
        let with = |peers| WgProfile { peers, ..WgProfile::default() };
        let before = with(vec![peer(0, 0), peer(1, 1)]);
        let mut settings = new_settings(&before);
        let set = |peer: usize, name: &str| Edit::SetPeer {
            public_key: keys()[peer].to_string(),
            key: "future".into(),
            value: value(name),
        };
        for edit in [set(0, "first"), set(1, "second")] {
            edit.apply(&mut settings).unwrap();
        }
        // The two swap their keys.
        for edit in edits(&settings, &before, &with(vec![peer(1, 0), peer(0, 1)])) {
            edit.apply(&mut settings).unwrap();
        }
        let peers = settings.peers();
        let found: Vec<_> =
            peers.iter().map(|p| (public_key(p).unwrap(), string(p, "future"))).collect();
        let expected =
            [(keys()[1].to_string(), Some("first")), (keys()[0].to_string(), Some("second"))];
        assert_eq!(found, expected);
    }

    #[test]
    fn hidden_secrets_are_left_alone() {
        let old = WgProfile { private_key: Secret::Hidden, ..WgProfile::default() };
        assert!(edits(&Settings::default(), &old, &old).is_empty());
    }
}
