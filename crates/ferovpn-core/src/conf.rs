//! Import and export of `wg-quick` files.

use std::fmt::Write;
use std::io::{self, Read};
use std::path::Path;

use zeroize::Zeroizing;

use crate::check::{Field, Finding, Level, PeerField, Surroundings, check, free_interface};
use crate::profile::{Draft, ProfileEntry};
use crate::review::join;
use crate::t;
use crate::text::clean;
use crate::wireguard::{
    Secret, WgPeer, WgProfile, interface_name, items, parse_dns, parse_firewall_mark,
    parse_keepalive, parse_mtu, parse_net, parse_port, parse_public_key, parse_secret_key,
};

/// Far more than a real file needs. A larger one is not read into memory.
const MAX_SIZE: u64 = 1024 * 1024;

/// What a file contained. Nothing in it has been run or saved.
#[derive(Debug, Clone)]
pub struct Import {
    pub draft: Draft,
    /// What could not be read, by line.
    pub findings: Vec<Finding>,
    /// Settings that FeroVPN cannot carry over.
    pub dropped: Vec<Dropped>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    pub line: usize,
    pub setting: String,
}

impl Import {
    /// Picks another interface if a profile already uses this one. Many files are called
    /// `wg0.conf`.
    pub fn avoid_used_interface(&mut self, profiles: &[ProfileEntry]) {
        let interface = &mut self.draft.wireguard.interface;
        let free = free_interface(interface, profiles);
        if free != *interface {
            let message = t!("interface-renamed", old = interface, new = free);
            self.findings.push(Finding::warning(Field::Interface, message));
            *interface = free;
        }
    }

    /// What is wrong with the file and with the profile it would become.
    pub fn all_findings(&self, around: Surroundings<'_>) -> Vec<Finding> {
        let mut findings = self.findings.clone();
        // A field that could not be read is not also missing.
        let unread = |finding: &Finding| {
            finding.field.is_some()
                && self.findings.iter().any(|f| f.level == Level::Error && f.field == finding.field)
        };
        findings.extend(check(&self.draft, around).into_iter().filter(|f| !unread(f)));
        findings
    }
}

/// Reads a file, and warns if other users can read the key in it.
pub fn read(path: &Path) -> io::Result<Import> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other(t!("not-a-file")));
    }
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let mut import = parse(&read_limited(file)?, &stem);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o044 != 0 {
            let message = t!("key-file-readable");
            import.findings.push(Finding::warning(Field::PrivateKey, message));
        }
    }
    Ok(import)
}

pub fn read_limited(source: impl Read) -> io::Result<Zeroizing<String>> {
    // With the full capacity from the start, no copies of the keys stay behind.
    let mut text = Zeroizing::new(String::with_capacity(64 * 1024));
    source.take(MAX_SIZE + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_SIZE {
        return Err(io::Error::other(t!("file-too-large")));
    }
    Ok(text)
}

#[derive(Clone, Copy)]
enum Section {
    None,
    Interface,
    Peer,
}

/// Commands that wg-quick runs. FeroVPN never does.
const SCRIPTS: [&str; 4] = ["preup", "postup", "predown", "postdown"];

/// Reads the text of a file. `name` becomes the name of the profile and its interface.
pub fn parse(text: &str, name: &str) -> Import {
    let mut profile = WgProfile { interface: interface_name(name), ..WgProfile::default() };
    let mut findings = Vec::new();
    let mut dropped = Vec::new();
    let mut section = Section::None;

    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let mut error = |field: Option<Field>, message| {
            findings.push(Finding { line: Some(number), ..Finding::error(field, message) });
        };
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = match line.to_ascii_lowercase().as_str() {
                "[interface]" => Section::Interface,
                "[peer]" => {
                    profile.peers.push(WgPeer::default());
                    Section::Peer
                }
                _ => {
                    error(None, t!("unknown-section"));
                    Section::None
                }
            };
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            error(None, t!("not-a-setting"));
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let result = match section {
            Section::Interface => interface_setting(&mut profile, key, value),
            Section::Peer => {
                let index = profile.peers.len() - 1;
                peer_setting(&mut profile.peers[index], index, key, value)
            }
            Section::None => {
                error(None, t!("outside-section"));
                continue;
            }
        };
        match result {
            Ok(()) => {}
            Err(Problem::Invalid(field, message)) => error(Some(field), message),
            Err(Problem::NotSupported { show_value }) => {
                let setting = if show_value { format!("{key} = {value}") } else { key.to_owned() };
                dropped.push(Dropped { line: number, setting: clean(&setting) });
            }
        }
    }
    let draft = Draft { name: name.to_owned(), autoconnect: false, wireguard: profile };
    Import { draft, findings, dropped }
}

enum Problem {
    Invalid(Field, String),
    /// The value of a setting we do not know might be a secret.
    NotSupported {
        show_value: bool,
    },
}

fn interface_setting(profile: &mut WgProfile, key: &str, value: &str) -> Result<(), Problem> {
    let invalid = |field| move |message| Problem::Invalid(field, message);
    match key.to_ascii_lowercase().as_str() {
        "privatekey" => {
            let key = parse_secret_key(value).map_err(invalid(Field::PrivateKey))?;
            profile.private_key = Secret::Known(key);
        }
        "address" => {
            for item in items(value) {
                let address = parse_net(item).map_err(invalid(Field::Addresses))?;
                profile.addresses.push(address);
            }
        }
        "dns" => {
            let (servers, domains) = parse_dns(value).map_err(invalid(Field::Dns))?;
            profile.dns.extend(servers);
            profile.dns_search.extend(domains);
        }
        "listenport" => {
            // Zero lets the system choose, as if the setting were not there.
            let port = if value == "0" { None } else { Some(parse_port(value)) };
            profile.listen_port = port.transpose().map_err(invalid(Field::ListenPort))?;
        }
        "mtu" => profile.mtu = Some(parse_mtu(value).map_err(invalid(Field::Mtu))?),
        "fwmark" => {
            profile.firewall_mark =
                parse_firewall_mark(value).map_err(invalid(Field::FirewallMark))?;
        }
        "table" if value.eq_ignore_ascii_case("auto") => profile.routes = true,
        "table" if value.eq_ignore_ascii_case("off") => profile.routes = false,
        "saveconfig" if value.eq_ignore_ascii_case("false") => {}
        "table" | "saveconfig" => return Err(Problem::NotSupported { show_value: true }),
        other => return Err(Problem::NotSupported { show_value: SCRIPTS.contains(&other) }),
    }
    Ok(())
}

fn peer_setting(peer: &mut WgPeer, index: usize, key: &str, value: &str) -> Result<(), Problem> {
    let invalid = |field| move |message| Problem::Invalid(Field::Peer(index, field), message);
    match key.to_ascii_lowercase().as_str() {
        "publickey" => {
            let key = parse_public_key(value).map_err(invalid(PeerField::PublicKey))?;
            peer.public_key = Some(key);
        }
        "presharedkey" => {
            let key = parse_secret_key(value).map_err(invalid(PeerField::PresharedKey))?;
            peer.preshared_key = Secret::Known(key);
        }
        "allowedips" => {
            for item in items(value) {
                peer.allowed_ips.push(parse_net(item).map_err(invalid(PeerField::AllowedIps))?);
            }
        }
        "endpoint" => {
            peer.endpoint = Some(value.parse().map_err(invalid(PeerField::Endpoint))?);
        }
        "persistentkeepalive" => {
            peer.keepalive = parse_keepalive(value).map_err(invalid(PeerField::Keepalive))?;
        }
        other => return Err(Problem::NotSupported { show_value: SCRIPTS.contains(&other) }),
    }
    Ok(())
}

/// Writes a `wg-quick` file. Where a secret is left out, a comment says so.
pub fn export(profile: &WgProfile, with_secrets: bool) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(4096 + 1024 * profile.peers.len()));
    write_file(&mut text, profile, with_secrets).expect("writing to a string cannot fail");
    text
}

fn write_file(text: &mut String, profile: &WgProfile, with_secrets: bool) -> std::fmt::Result {
    let secret = |text: &mut String, name: &str, secret: &Secret| match secret {
        Secret::None => Ok(()),
        Secret::Known(key) if with_secrets => writeln!(text, "{name} = {}", *key.expose()),
        _ => writeln!(text, "# {name}: {}", t!("export-left-out")),
    };
    writeln!(text, "[Interface]")?;
    secret(text, "PrivateKey", &profile.private_key)?;
    writeln!(text, "Address = {}", join(&profile.addresses))?;
    // wg-quick takes only addresses and domains.
    let dns = profile.dns.iter().map(|server| server.address().to_string());
    let dns: Vec<_> = dns.chain(profile.dns_search.iter().cloned()).collect();
    if !dns.is_empty() {
        writeln!(text, "DNS = {}", join(&dns))?;
    }
    if let Some(port) = profile.listen_port {
        writeln!(text, "ListenPort = {port}")?;
    }
    if let Some(mtu) = profile.mtu {
        writeln!(text, "MTU = {mtu}")?;
    }
    if let Some(mark) = profile.firewall_mark {
        writeln!(text, "FwMark = {mark:#x}")?;
    }
    if !profile.routes {
        writeln!(text, "Table = off")?;
    }
    for peer in &profile.peers {
        writeln!(text, "\n[Peer]")?;
        if let Some(key) = peer.public_key {
            writeln!(text, "PublicKey = {key}")?;
        }
        secret(text, "PresharedKey", &peer.preshared_key)?;
        writeln!(text, "AllowedIPs = {}", join(&peer.allowed_ips))?;
        if let Some(endpoint) = &peer.endpoint {
            writeln!(text, "Endpoint = {endpoint}")?;
        }
        if peer.keepalive != 0 {
            writeln!(text, "PersistentKeepalive = {}", peer.keepalive)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::key::SecretKey;
    use crate::wireguard::{DnsServer, Endpoint};

    const FILE: &str = "\u{feff}# a comment
[interface]
PrivateKey=+H8vNQZtXqbpjcfzKTes7LbAB0HRzbimp6+tR2sj9Hg= # mine
Address = 10.0.0.2/24
address = fd00::2/64, 10.9.9.9
DNS = 10.0.0.1, corp.example
ListenPort = 51820
MTU = 1380
FwMark = 0xca6c
Table = 1234
SaveConfig = true
PostUp = iptables -A FORWARD -i %i -j ACCEPT; echo \u{1b}[2J
Jc = 4
[Peer]
PublicKey = kfyaOhgr8EVrkwvLlTuQgHITHieKfM5mPrtxLW4anW0=
PresharedKey = 2HSe6pWWxEISzELf/W4cEXzcCNSpiGkIEEq+96rN5mg=
AllowedIPs = 0.0.0.0/0
AllowedIPs = ::/0
Endpoint = [2001:db8::1]:51820
PersistentKeepalive = 25
[Peer]
PublicKey = ijJF8IBcCAmFC/WWive0IjE8B+jxRdYeJUCVSkTJmSY=
AllowedIPs =
PersistentKeepalive = off
";

    #[test]
    fn a_full_file() {
        let import = parse(FILE, "office vpn");
        assert_eq!(import.findings, []);
        let Draft { name, wireguard: profile, .. } = import.draft;
        assert_eq!((name.as_str(), profile.interface.as_str()), ("office vpn", "office-vpn"));
        assert_eq!(join(&profile.addresses), "10.0.0.2/24, fd00::2/64, 10.9.9.9/32");
        assert_eq!(join(&profile.dns), "10.0.0.1");
        assert_eq!(profile.dns_search, ["corp.example"]);
        assert_eq!(profile.listen_port, Some(51820));
        assert_eq!(profile.mtu, Some(1380));
        assert_eq!(profile.firewall_mark, Some(51820));
        let [first, second] = &profile.peers[..] else { panic!("{:?}", profile.peers) };
        assert_eq!(join(&first.allowed_ips), "0.0.0.0/0, ::/0");
        assert_eq!(first.endpoint.as_ref().unwrap().to_string(), "[2001:db8::1]:51820");
        assert_eq!((first.keepalive, second.keepalive), (25, 0));
        assert!(first.preshared_key.known().is_some());
        assert_eq!(second.preshared_key, Secret::None);
    }

    #[test]
    fn nothing_is_dropped_silently() {
        let dropped = parse(FILE, "x").dropped;
        let dropped: Vec<_> = dropped.iter().map(|d| (d.line, d.setting.as_str())).collect();
        let expected = [
            (10, "Table = 1234"),
            (11, "SaveConfig = true"),
            (12, "PostUp = iptables -A FORWARD -i %i -j ACCEPT; echo"),
            // Not its value, which could be a secret.
            (13, "Jc"),
        ];
        assert_eq!(dropped.iter().map(|(l, s)| (*l, s.trim_end())).collect::<Vec<_>>(), expected);
    }

    #[test]
    fn mistakes_are_reported_by_line_and_without_keys() {
        let text = "PrivateKey = x\n[Interface]\nPrivateKey = SECRETxyz\nAddress = 10.0.0.300\n\
                    nonsense\n[Peer]\nEndpoint = nowhere\n[Other]\nA = b";
        let import = parse(text, "x");
        let lines: Vec<_> = import.findings.iter().filter_map(|finding| finding.line).collect();
        assert_eq!(lines, [1, 3, 4, 5, 7, 8, 9]);
        assert!(!format!("{import:?}").contains("SECRETxyz"));
    }

    #[test]
    fn a_table_that_is_off_is_carried_over() {
        let import = parse("[Interface]\nTable = off", "x");
        assert!(!import.draft.wireguard.routes);
        assert!(import.dropped.is_empty());
    }

    #[test]
    fn export_leaves_secrets_out_unless_asked() {
        let profile = parse(FILE, "x").draft.wireguard;
        let text = export(&profile, false);
        assert!(!text.contains("+H8vNQ") && !text.contains("2HSe6p"), "{}", *text);
        assert!(text.contains("# PrivateKey: "));
        let text = export(&profile, true);
        assert!(text.contains("+H8vNQ") && text.contains("2HSe6p"));
    }

    #[test]
    fn reading_checks_size_and_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("wg7.conf");
        std::fs::write(&path, FILE).unwrap();
        let findings = |mode| {
            std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
            read(&path).unwrap().findings.len()
        };
        assert_eq!((findings(0o600), findings(0o644)), (0, 1));
        assert_eq!(read(&path).unwrap().draft.wireguard.interface, "wg7");
        std::fs::write(&path, "#".repeat(MAX_SIZE as usize + 1)).unwrap();
        assert!(read(&path).is_err());
        assert!(read(folder.path()).is_err());
    }

    fn any_profile() -> impl Strategy<Value = WgProfile> {
        let net = || {
            prop_oneof![
                (any::<[u8; 4]>(), 0..=32u8).prop_map(|(a, p)| (std::net::IpAddr::from(a), p)),
                (any::<[u8; 16]>(), 0..=128u8).prop_map(|(a, p)| (std::net::IpAddr::from(a), p)),
            ]
            .prop_map(|(address, prefix)| ipnet::IpNet::new(address, prefix).unwrap())
        };
        let nets = move || prop::collection::vec(net(), 0..4);
        let key = || any::<bool>().prop_map(|_| SecretKey::generate_private());
        let endpoint = (net(), 1..=u16::MAX)
            .prop_map(|(net, port)| Endpoint { host: net.addr().to_string(), port });
        let peer =
            (key(), nets(), prop::option::of(endpoint), prop::option::of(key()), any::<u16>())
                .prop_map(|(key, allowed_ips, endpoint, preshared, keepalive)| WgPeer {
                    public_key: Some(key.public()),
                    allowed_ips,
                    endpoint,
                    preshared_key: preshared.map_or(Secret::None, Secret::Known),
                    keepalive,
                    stored_as: None,
                });
        let numbers = (
            prop::option::of(1..=u16::MAX),
            prop::option::of(576..=65535u32),
            prop::option::of(1..=u32::MAX),
            any::<bool>(),
        );
        let dns = (nets(), prop::collection::vec("[a-z]{1,9}\\.[a-z]{2,5}", 0..3));
        (key(), nets(), dns, numbers, prop::collection::vec(peer, 0..4)).prop_map(
            |(key, addresses, (dns, dns_search), (port, mtu, mark, routes), peers)| WgProfile {
                interface: "x".into(),
                private_key: Secret::Known(key),
                addresses,
                dns: dns.iter().map(|net| DnsServer::from(net.addr())).collect(),
                dns_search,
                listen_port: port,
                mtu,
                firewall_mark: mark,
                routes,
                peers,
            },
        )
    }

    proptest! {
        #[test]
        fn an_exported_file_can_be_imported(profile in any_profile()) {
            let import = parse(&export(&profile, true), "x");
            prop_assert_eq!(import.findings, []);
            prop_assert_eq!(import.dropped, []);
            prop_assert_eq!(import.draft.wireguard, profile);
        }

        #[test]
        fn any_text_can_be_parsed(text in "(\\[(Interface|Peer)\\]\n|[A-Za-z]{0,12} ?=? ?\\PC{0,20}\n){0,20}") {
            parse(&text, &text);
        }
    }
}
