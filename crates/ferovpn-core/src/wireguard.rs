//! WireGuard profiles, and reading their fields from text.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;

use crate::key::{PublicKey, SecretKey};
use crate::t;

#[derive(Debug, Clone, PartialEq)]
pub struct WgProfile {
    pub interface: String,
    pub private_key: Secret,
    pub addresses: Vec<IpNet>,
    pub dns: Vec<DnsServer>,
    pub dns_search: Vec<String>,
    pub listen_port: Option<u16>,
    pub mtu: Option<u32>,
    pub firewall_mark: Option<u32>,
    /// Whether traffic for the peers' allowed IPs is sent into the tunnel.
    pub routes: bool,
    pub peers: Vec<WgPeer>,
}

impl Default for WgProfile {
    fn default() -> Self {
        Self {
            interface: String::new(),
            private_key: Secret::None,
            addresses: Vec::new(),
            dns: Vec::new(),
            dns_search: Vec::new(),
            listen_port: None,
            mtu: None,
            firewall_mark: None,
            routes: true,
            peers: Vec::new(),
        }
    }
}

impl WgProfile {
    /// Whether there are secrets that the backend did not give.
    pub fn has_hidden_secrets(&self) -> bool {
        self.private_key == Secret::Hidden
            || self.peers.iter().any(|peer| peer.preshared_key == Secret::Hidden)
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct WgPeer {
    /// Missing only while the user is still filling it in.
    pub public_key: Option<PublicKey>,
    pub allowed_ips: Vec<IpNet>,
    pub endpoint: Option<Endpoint>,
    pub preshared_key: Secret,
    /// Seconds. Zero means off.
    pub keepalive: u16,
    /// The key by which the backend knows this peer. `None` for a new peer.
    pub stored_as: Option<PublicKey>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub enum Secret {
    #[default]
    None,
    /// The backend has one, or asks for it when connecting, but it was not read.
    Hidden,
    Known(SecretKey),
}

impl Secret {
    pub fn known(&self) -> Option<&SecretKey> {
        if let Secret::Known(key) = self { Some(key) } else { None }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Endpoint { host, port } = self;
        if host.contains(':') { write!(f, "[{host}]:{port}") } else { write!(f, "{host}:{port}") }
    }
}

impl FromStr for Endpoint {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid = || t!("invalid-endpoint", value = text);
        let (host, port) = text.rsplit_once(':').ok_or_else(invalid)?;
        let host = match host.strip_prefix('[').and_then(|host| host.strip_suffix(']')) {
            Some(address) => {
                // A link-local address can name its interface, as in fe80::1%eth0.
                let plain = address.split('%').next().unwrap_or_default();
                plain.parse::<Ipv6Addr>().map_err(|_| invalid())?;
                address
            }
            None if is_host_name(host) => host,
            None => return Err(invalid()),
        };
        Ok(Self { host: host.to_owned(), port: port_number(port).ok_or_else(invalid)? })
    }
}

/// A DNS server. NetworkManager also knows forms such as `dns+tls://1.1.1.1#one.one`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsServer {
    text: String,
    address: IpAddr,
}

impl DnsServer {
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// Whether there is nothing but an address.
    pub fn is_plain(&self) -> bool {
        self.text.parse::<IpAddr>().is_ok()
    }
}

impl From<IpAddr> for DnsServer {
    fn from(address: IpAddr) -> Self {
        Self { text: address.to_string(), address }
    }
}

impl fmt::Display for DnsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl FromStr for DnsServer {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid = || t!("invalid-dns", value = text);
        let server = text.split_once("://").map_or(text, |(_, server)| server);
        let server = server.split('#').next().unwrap_or_default();
        let address = server.parse().ok().or_else(|| {
            // With a port: 1.1.1.1:53 or [::1]:53.
            let (address, port) = server.rsplit_once(':')?;
            port_number(port)?;
            let bare = address.strip_prefix('[').and_then(|a| a.strip_suffix(']'));
            bare.unwrap_or(address).parse().ok()
        });
        if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(invalid());
        }
        Ok(Self { text: text.to_owned(), address: address.ok_or_else(invalid)? })
    }
}

/// Splits `a, b c` into its parts.
pub fn items(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c == ',' || c.is_whitespace()).filter(|item| !item.is_empty())
}

/// An address with an optional prefix length.
pub fn parse_net(text: &str) -> Result<IpNet, String> {
    text.parse::<IpNet>()
        .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| t!("invalid-address", value = text))
}

/// Separates DNS servers from search domains, which wg-quick keeps in one list.
pub fn parse_dns(text: &str) -> Result<(Vec<DnsServer>, Vec<String>), String> {
    let (mut servers, mut domains) = (Vec::new(), Vec::new());
    for item in items(text) {
        match item.parse() {
            Ok(server) => servers.push(server),
            // What looks like a mistyped address is not a domain.
            Err(e) if !is_search_domain(item) => return Err(e),
            Err(_) => domains.push(item.to_owned()),
        }
    }
    Ok((servers, domains))
}

pub fn parse_port(text: &str) -> Result<u16, String> {
    port_number(text).ok_or_else(|| t!("invalid-port", value = text))
}

pub fn parse_mtu(text: &str) -> Result<u32, String> {
    let mtu = text.parse().ok().filter(|mtu| (576..=65535).contains(mtu));
    mtu.ok_or_else(|| t!("invalid-mtu", value = text))
}

/// Decimal, or hexadecimal after `0x`. Zero and `off` mean none.
pub fn parse_firewall_mark(text: &str) -> Result<Option<u32>, String> {
    if text.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let mark = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(digits) => u32::from_str_radix(digits, 16),
        None => text.parse(),
    };
    let mark = mark.map_err(|_| t!("invalid-mark", value = text))?;
    Ok((mark != 0).then_some(mark))
}

pub fn parse_keepalive(text: &str) -> Result<u16, String> {
    if text.eq_ignore_ascii_case("off") {
        return Ok(0);
    }
    text.parse().map_err(|_| t!("invalid-keepalive", value = text))
}

pub fn parse_public_key(text: &str) -> Result<PublicKey, String> {
    text.parse().map_err(|_| t!("invalid-key"))
}

/// The error does not repeat the text, because that may be most of a key.
pub fn parse_secret_key(text: &str) -> Result<SecretKey, String> {
    text.parse().map_err(|_| t!("invalid-key"))
}

/// What Linux accepts as the name of an interface.
pub fn is_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && !matches!(name, "." | ".." | "all" | "default" | "bonding_masters")
        && name.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b':' | b'%'))
}

/// Turns any text into an interface name.
pub fn interface_name(text: &str) -> String {
    let allowed = |c: &char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    let spaced = text.trim().replace(char::is_whitespace, "-");
    let name: String = spaced.chars().filter(allowed).take(15).collect();
    if is_interface_name(&name) { name } else { "wg0".to_owned() }
}

pub(crate) fn port_number(text: &str) -> Option<u16> {
    // `parse` alone would accept "+1".
    text.bytes().all(|b| b.is_ascii_digit()).then(|| text.parse().ok())?.filter(|port| *port != 0)
}

pub(crate) fn is_host_name(text: &str) -> bool {
    let label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
    };
    let text = text.strip_suffix('.').unwrap_or(text);
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return text.parse::<std::net::Ipv4Addr>().is_ok();
    }
    text.len() <= 253 && text.split('.').all(label)
}

/// NetworkManager lets `~` stand in front of a domain, or alone for all domains.
fn is_search_domain(text: &str) -> bool {
    text == "~" || is_host_name(text.strip_prefix('~').unwrap_or(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        for good in
            ["vpn.example.com:51820", "192.0.2.1:1", "[2001:db8::1]:65535", "[fe80::1%eth0]:1"]
        {
            assert_eq!(good.parse::<Endpoint>().unwrap().to_string(), good);
        }
        for bad in [
            "",
            ":1",
            "host",
            "host:",
            "host:0",
            "host:65536",
            "host:+1",
            "2001:db8::1:51820",
            "[host]:1",
            "192.0.2.300:1",
            "192.0.2:1",
            "a b:1",
            "http://host:1",
            "host/:1",
        ] {
            assert!(bad.parse::<Endpoint>().is_err(), "{bad}");
        }
    }

    #[test]
    fn dns_servers_and_domains() {
        let (servers, domains) = parse_dns("10.0.0.1, fd00::1 corp.example,~lan").unwrap();
        assert_eq!(
            servers.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            ["10.0.0.1", "fd00::1"]
        );
        assert_eq!(domains, ["corp.example", "~lan"]);
        let server: DnsServer = "dns+tls://1.1.1.1#one.one".parse().unwrap();
        assert_eq!(server.address(), "1.1.1.1".parse::<IpAddr>().unwrap());
        assert!(!server.is_plain());
        for bad in ["10.0.0", "10.0.0.256", "fd00::x", "10.0.0.1/24", "http://x"] {
            assert!(parse_dns(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(parse_net("10.0.0.2").unwrap().to_string(), "10.0.0.2/32");
        assert_eq!(parse_net("10.0.0.2/24").unwrap().to_string(), "10.0.0.2/24");
        assert!(parse_net("10.0.0.2/33").is_err());
        assert_eq!(parse_firewall_mark("0xCa6c"), Ok(Some(51820)));
        assert_eq!(parse_firewall_mark("off"), Ok(None));
        assert!(parse_firewall_mark("0x").is_err());
        assert_eq!(parse_keepalive("off"), Ok(0));
        assert!(parse_mtu("100").is_err());
    }

    #[test]
    fn interface_names() {
        assert_eq!(interface_name("Mijn café, Amsterdam (nieuw)"), "Mijn-caf-Amster");
        assert_eq!(interface_name("漢字"), "wg0");
        assert!(!is_interface_name("sixteen-letters-"));
        assert!(!is_interface_name("a/b"));
        assert!(!is_interface_name("é"));
    }
}
