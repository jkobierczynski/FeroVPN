//! Checks before saving. Errors block saving, warnings do not.

use std::collections::HashMap;
use std::fmt;

use ipnet::IpNet;

use crate::certificate::{self, CertificateInfo};
use crate::openvpn::{Auth, Keeper, KeyFile, OvpnProfile, Password, SharedKey, TlsKind, is_weak};
use crate::profile::{Config, Draft, LocalNetwork, Profile, ProfileEntry, ProfileId};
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

    Gateways,
    Port,
    Protocol,
    Authentication,
    User,
    Password,
    OneTimeCode,
    Ca,
    Certificate,
    Key,
    KeyPassword,
    StaticKey,
    TlsKind,
    TlsKey,
    KeyDirection,
    DataCiphers,
    Cipher,
    Digest,
    Compression,
    ServerCertificate,
    ServerName,
    AllTraffic,
    ExtraRoutes,
    OtherOptions,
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
            Field::Gateways => t!("field-gateways"),
            Field::Port => t!("field-port"),
            Field::Protocol => t!("field-protocol"),
            Field::Authentication => t!("field-authentication"),
            Field::User => t!("label-user"),
            Field::Password => t!("field-password"),
            Field::OneTimeCode => t!("field-one-time-code"),
            Field::Ca => t!("field-ca"),
            Field::Certificate => t!("field-certificate"),
            Field::Key => t!("field-key"),
            Field::KeyPassword => t!("field-key-password"),
            Field::StaticKey => t!("field-static-key"),
            Field::TlsKind => t!("field-tls-kind"),
            Field::TlsKey => t!("field-tls-key"),
            Field::KeyDirection => t!("field-key-direction"),
            Field::DataCiphers => t!("field-data-ciphers"),
            Field::Cipher => t!("field-cipher"),
            Field::Digest => t!("field-digest"),
            Field::Compression => t!("field-compression"),
            Field::ServerCertificate => t!("field-server-certificate"),
            Field::ServerName => t!("field-server-name"),
            Field::AllTraffic => t!("field-all-traffic"),
            Field::ExtraRoutes => t!("field-extra-routes"),
            Field::OtherOptions => t!("field-other-options"),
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
    match &draft.config {
        Config::WireGuard(profile) => check_wireguard(profile, around, &mut findings),
        Config::OpenVpn(profile) => check_openvpn(profile, &mut findings),
    }
    findings
}

fn check_wireguard(profile: &WgProfile, around: Surroundings<'_>, findings: &mut Vec<Finding>) {
    let others = || around.profiles.iter().filter(|entry| Some(&entry.id) != around.itself);
    let interface = &profile.interface;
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
    check_interface(profile, findings);
    check_peers(profile, findings);
    if profile.routes {
        check_routes(profile, around.networks, findings);
    }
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

/// A certificate that expires this soon is worth a warning.
const DAYS_LEFT: u64 = 30;

fn check_openvpn(profile: &OvpnProfile, findings: &mut Vec<Finding>) {
    if profile.gateways.is_empty() {
        findings.push(Finding::error(Field::Gateways, t!("required")));
    }
    let auth = profile.auth;
    if auth.has_password() {
        if profile.user.is_empty() {
            findings.push(Finding::warning(Field::User, t!("no-user")));
        }
        let keeps = |password: &Password| {
            matches!(password, Password::Stored(_) | Password::Kept(Keeper::FirstAnswer))
        };
        if profile.code.is_some() && keeps(&profile.password) {
            findings.push(Finding::error(Field::Password, t!("code-with-stored-password")));
        }
    }
    if auth == Auth::StaticKey {
        check_shared_key(Field::StaticKey, &profile.static_key, findings);
        findings.push(Finding::warning(Field::Authentication, t!("static-key-outdated")));
    } else {
        if let Some(content) = check_file(Field::Ca, profile.ca.as_ref(), findings) {
            check_certificate(Field::Ca, &content, findings);
        }
        if profile.tls_kind != TlsKind::None {
            check_shared_key(Field::TlsKey, &profile.tls_key, findings);
        }
        if !profile.server_certificate && profile.server_name.is_none() {
            let message = t!("server-not-checked");
            findings.push(Finding::warning(Field::ServerCertificate, message));
        }
    }
    if auth.has_certificate() {
        let certificate = check_file(Field::Certificate, profile.certificate.as_ref(), findings)
            .and_then(|content| check_certificate(Field::Certificate, &content, findings));
        let key = check_file(Field::Key, profile.key.as_ref(), findings);
        check_readable(Field::Key, profile.key.as_ref(), findings);
        if let (Some(certificate), Some(key)) = (certificate, key) {
            if !certificate::is_pem(&key) && !certificate::is_binary(&key) {
                findings.push(Finding::error(Field::Key, t!("not-a-key")));
            } else if certificate::matches(&certificate, &key) == Some(false) {
                findings.push(Finding::error(Field::Key, t!("key-of-another-certificate")));
            }
        }
    }
    for (field, names) in [
        (Field::DataCiphers, &profile.data_ciphers[..]),
        (Field::Cipher, std::slice::from_ref(&profile.cipher)),
        (Field::Digest, std::slice::from_ref(&profile.digest)),
    ] {
        for name in names.iter().filter(|name| is_weak(name)) {
            findings.push(Finding::warning(field, t!("weak-algorithm", name = name)));
        }
    }
    if profile.compression.compresses() {
        findings.push(Finding::warning(Field::Compression, t!("compression-is-risky")));
    }
    for file in profile.option_files.values() {
        check_file(Field::OtherOptions, Some(file), findings);
    }
}

/// Reads a file that is needed. Says so if that is not possible.
fn check_file(
    field: Field,
    file: Option<&KeyFile>,
    findings: &mut Vec<Finding>,
) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let Some(file) = file else {
        findings.push(Finding::error(field, t!("required")));
        return None;
    };
    match certificate::content(file) {
        Ok(content) => Some(content),
        // NetworkManager reads it as root, so this can be right. We just cannot tell.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            findings.push(Finding::warning(field, t!("file-not-checked", path = file)));
            None
        }
        Err(e) => {
            findings.push(Finding::error(field, t!("file-error", path = file, reason = e)));
            None
        }
    }
}

fn check_certificate(
    field: Field,
    content: &[u8],
    findings: &mut Vec<Finding>,
) -> Option<CertificateInfo> {
    let Some(info) = certificate::certificate(content) else {
        // A PKCS#12 file has one, but it takes a password to see it.
        if !certificate::is_binary(content) {
            findings.push(Finding::error(field, t!("not-a-certificate")));
        }
        return None;
    };
    match certificate::time_left(&info).map(|left| left.as_secs() / (24 * 60 * 60)) {
        None => findings.push(Finding::warning(field, t!("certificate-expired"))),
        Some(days) if days < DAYS_LEFT => {
            findings.push(Finding::warning(field, t!("certificate-expires", days = days)));
        }
        Some(_) => {}
    }
    if let Some(name) = info.weak_signature {
        findings.push(Finding::warning(field, t!("weak-algorithm", name = name)));
    }
    Some(info)
}

fn check_shared_key(field: Field, key: &SharedKey, findings: &mut Vec<Finding>) {
    if check_file(field, key.file.as_ref(), findings).is_some_and(|key| !certificate::is_pem(&key))
    {
        findings.push(Finding::error(field, t!("not-a-key")));
    }
    check_readable(field, key.file.as_ref(), findings);
}

fn check_readable(field: Field, file: Option<&KeyFile>, findings: &mut Vec<Finding>) {
    if let Some(KeyFile::Path(path)) = file
        && certificate::is_readable_by_others(path)
    {
        findings.push(Finding::warning(field, t!("key-file-readable")));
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
            config: Config::WireGuard(WgProfile {
                interface: "wg0".into(),
                private_key: Secret::Known(SecretKey::generate_private()),
                addresses: vec!["10.0.0.2/24".parse().unwrap()],
                peers: peers.iter().map(|allowed| peer(allowed)).collect(),
                ..WgProfile::default()
            }),
        }
    }

    fn wireguard(draft: &mut Draft) -> &mut WgProfile {
        let Config::WireGuard(profile) = &mut draft.config else { panic!() };
        profile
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
            config: Config::WireGuard(WgProfile {
                peers: vec![WgPeer::default()],
                ..WgProfile::default()
            }),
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
        let own = wireguard(&mut profile).private_key.known().unwrap().public();
        wireguard(&mut profile).peers[0].public_key = Some(own);
        wireguard(&mut profile).peers[1].public_key = Some(own);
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
        wireguard(&mut profile).routes = false;
        assert_eq!(found(&profile, around), []);
    }

    #[test]
    fn dns() {
        let mut profile = draft(&[&["0.0.0.0/0"]]);
        assert_eq!(alone(&profile), [(Warning, Some(Field::Dns))]);
        wireguard(&mut profile).dns = vec!["10.0.0.1".parse().unwrap()];
        assert_eq!(alone(&profile), []);
        wireguard(&mut profile).dns = vec!["fd00::1".parse().unwrap()];
        assert_eq!(alone(&profile), [(Error, Some(Field::Dns))]);
    }

    #[test]
    fn clashes_with_other_profiles() {
        let mut profile = draft(&[&["10.0.0.0/24"]]);
        let existing = [ProfileEntry {
            id: ProfileId("1".into()),
            name: "home".into(),
            autoconnect: false,
            profile: Profile::WireGuard(wireguard(&mut profile).clone()),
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

    fn openvpn() -> OvpnProfile {
        let data = |name: &str| {
            let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
            Some(KeyFile::Inline {
                name: "x",
                content: std::fs::read(folder.join(name)).unwrap().into(),
            })
        };
        OvpnProfile {
            gateways: vec!["vpn.example.com".parse().unwrap()],
            user: "jdoe".into(),
            ca: data("ca.crt"),
            certificate: data("ec.crt"),
            key: data("ec.key"),
            ..OvpnProfile::default()
        }
    }

    fn openvpn_findings(change: impl FnOnce(&mut OvpnProfile)) -> Vec<(Level, Option<Field>)> {
        let mut profile = openvpn();
        change(&mut profile);
        let config = Config::OpenVpn(profile.into());
        alone(&Draft { name: "office".into(), autoconnect: false, config })
    }

    #[test]
    fn required_openvpn_fields_depend_on_the_authentication() {
        assert_eq!(openvpn_findings(|_| {}), []);
        let errors = |auth, fields: &[Field]| {
            let found = openvpn_findings(|profile| {
                let name = profile.gateways.clone();
                *profile = OvpnProfile { auth, gateways: name, ..OvpnProfile::default() };
            });
            let errors: Vec<_> = found.iter().filter(|f| f.0 == Error).map(|f| f.1).collect();
            assert_eq!(errors, fields.iter().map(|field| Some(*field)).collect::<Vec<_>>());
        };
        errors(Auth::Password, &[Field::Ca]);
        errors(Auth::Both, &[Field::Ca, Field::Certificate, Field::Key]);
        errors(Auth::Certificate, &[Field::Ca, Field::Certificate, Field::Key]);
        errors(Auth::StaticKey, &[Field::StaticKey]);
        let no_gateway = openvpn_findings(|profile| profile.gateways.clear());
        assert_eq!(no_gateway, [(Error, Some(Field::Gateways))]);
    }

    #[test]
    fn openvpn_files() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("client.key");
        let KeyFile::Inline { content, .. } = openvpn().key.unwrap() else { panic!() };
        std::fs::write(&path, &content).unwrap();
        let with_key = |mode, path: &std::path::Path| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                folder.path().join("client.key"),
                PermissionsExt::from_mode(mode),
            )
            .unwrap();
            openvpn_findings(|profile| profile.key = Some(KeyFile::Path(path.to_owned())))
        };
        assert_eq!(with_key(0o600, &path), []);
        assert_eq!(with_key(0o640, &path), [(Warning, Some(Field::Key))]);
        assert_eq!(with_key(0o600, &folder.path().join("gone")), [(Error, Some(Field::Key))]);

        // The wrong file, or two that do not belong together.
        let ca_as_key = openvpn_findings(|profile| {
            profile.tls_kind = TlsKind::Crypt;
            profile.tls_key.file =
                Some(KeyFile::Inline { name: "x", content: b"hello".to_vec().into() });
        });
        assert_eq!(ca_as_key, [(Error, Some(Field::TlsKey))]);
        let mixed = openvpn_findings(|profile| profile.certificate = profile.ca.clone());
        assert_eq!(mixed, [(Error, Some(Field::Key))]);
        let not_one = openvpn_findings(|profile| profile.certificate = profile.key.clone());
        assert_eq!(not_one, [(Error, Some(Field::Certificate))]);
    }

    #[test]
    fn risky_openvpn_settings() {
        let warning = |field, change: fn(&mut OvpnProfile)| {
            assert_eq!(openvpn_findings(change), [(Warning, Some(field))]);
        };
        warning(Field::User, |profile| profile.user.clear());
        warning(Field::Digest, |profile| profile.digest = "SHA1".into());
        warning(Field::Cipher, |profile| profile.cipher = "DES-EDE3-CBC".into());
        warning(Field::DataCiphers, |profile| {
            profile.data_ciphers = vec!["AES-256-GCM".into(), "BF-CBC".into()];
        });
        warning(Field::Compression, |profile| {
            profile.compression = crate::openvpn::Compression::Lz4;
        });
        warning(Field::ServerCertificate, |profile| profile.server_certificate = false);
        let stored = openvpn_findings(|profile| {
            profile.code = Some(crate::openvpn::CodePrompt::default());
            profile.password = Password::Stored("x".to_owned().into());
        });
        assert_eq!(stored, [(Error, Some(Field::Password))]);
    }
}
