//! OpenVPN profiles, and reading their fields from text.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ipnet::IpNet;
use zeroize::Zeroizing;

use crate::t;
use crate::wireguard::{is_host_name, items, port_number};

#[derive(Debug, Clone, PartialEq)]
pub struct OvpnProfile {
    /// Tried in this order.
    pub gateways: Vec<Gateway>,
    /// For gateways without their own.
    pub port: Option<u16>,
    pub tcp: bool,
    pub auth: Auth,
    pub user: String,
    pub password: Password,
    /// A code that the server wants together with the password.
    pub code: Option<CodePrompt>,
    pub ca: Option<KeyFile>,
    pub certificate: Option<KeyFile>,
    pub key: Option<KeyFile>,
    pub key_password: Password,
    pub static_key: SharedKey,
    pub tls_kind: TlsKind,
    pub tls_key: SharedKey,
    pub data_ciphers: Vec<String>,
    pub cipher: String,
    pub digest: String,
    pub compression: Compression,
    pub mtu: Option<u32>,
    /// Whether the other side must have a server's certificate.
    pub server_certificate: bool,
    pub server_name: Option<ServerName>,
    /// Whether everything may go through the tunnel, or only its own networks.
    pub all_traffic: bool,

    // Only an import fills these in. In an existing profile they stay as they are.
    pub routes: Vec<IpNet>,
    /// NetworkManager's names and values of further options.
    pub options: BTreeMap<&'static str, String>,
    pub option_files: BTreeMap<&'static str, KeyFile>,
}

impl Default for OvpnProfile {
    fn default() -> Self {
        Self {
            gateways: Vec::new(),
            port: None,
            tcp: false,
            auth: Auth::Both,
            user: String::new(),
            password: Password::Ask,
            code: None,
            ca: None,
            certificate: None,
            key: None,
            key_password: Password::Ask,
            static_key: SharedKey::default(),
            tls_kind: TlsKind::None,
            tls_key: SharedKey::default(),
            data_ciphers: Vec::new(),
            cipher: String::new(),
            digest: String::new(),
            compression: Compression::Unset,
            mtu: None,
            server_certificate: true,
            server_name: None,
            all_traffic: true,
            routes: Vec::new(),
            options: BTreeMap::new(),
            option_files: BTreeMap::new(),
        }
    }
}

impl OvpnProfile {
    /// Every file with its place, used by the authentication type or not.
    pub fn files_mut(&mut self) -> impl Iterator<Item = &mut KeyFile> {
        [
            &mut self.ca,
            &mut self.certificate,
            &mut self.key,
            &mut self.static_key.file,
            &mut self.tls_key.file,
        ]
        .into_iter()
        .flatten()
        .chain(self.option_files.values_mut())
    }
}

/// How the two sides recognise each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    Certificate,
    Password,
    Both,
    StaticKey,
}

impl Auth {
    pub const ALL: [Auth; 4] = [Auth::Certificate, Auth::Password, Auth::Both, Auth::StaticKey];

    pub fn has_password(self) -> bool {
        matches!(self, Auth::Password | Auth::Both)
    }

    pub fn has_certificate(self) -> bool {
        matches!(self, Auth::Certificate | Auth::Both)
    }
}

impl fmt::Display for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self {
            Auth::Certificate => t!("auth-certificate"),
            Auth::Password => t!("auth-password"),
            Auth::Both => t!("auth-both"),
            Auth::StaticKey => t!("auth-static-key"),
        })
    }
}

/// What happens to a password. `Debug` does not show it.
#[derive(Clone, PartialEq)]
pub enum Password {
    /// Asked for at every connection and stored nowhere.
    Ask,
    /// Stored for the whole system.
    Stored(Zeroizing<String>),
    /// Left where it is, because the backend did not give it.
    Kept(Keeper),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeper {
    System,
    /// The desktop's keyring.
    Keyring,
    /// The profile says that there is no password.
    NotRequired,
    /// Nowhere yet, but the system will keep the first one that it is given.
    FirstAnswer,
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Password::Ask => f.write_str("Ask"),
            Password::Stored(_) => f.write_str("Stored"),
            Password::Kept(keeper) => write!(f, "Kept({keeper:?})"),
        }
    }
}

/// OpenVPN calls this a static challenge.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CodePrompt {
    /// What the server's administrator wants the user to read.
    pub text: String,
    /// Whether the code may be visible while it is typed.
    pub echo: bool,
    /// Sends the code directly after the password instead of separately.
    pub joined: bool,
}

/// A certificate or key.
#[derive(Clone, PartialEq)]
pub enum KeyFile {
    Path(PathBuf),
    /// From an imported file. The backend writes it to a file of its own.
    Inline {
        name: &'static str,
        content: Zeroizing<Vec<u8>>,
    },
}

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyFile::Path(path) => write!(f, "{path:?}"),
            KeyFile::Inline { name, .. } => write!(f, "Inline({name})"),
        }
    }
}

impl fmt::Display for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyFile::Path(path) => write!(f, "{}", path.display()),
            KeyFile::Inline { .. } => f.write_str(&t!("inline-file")),
        }
    }
}

/// A key that both sides have.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SharedKey {
    pub file: Option<KeyFile>,
    /// 0 on one side and 1 on the other, or not used by either.
    pub direction: Option<u8>,
}

/// What the shared key does to the packets that set up the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsKind {
    None,
    Auth,
    Crypt,
    CryptV2,
}

impl TlsKind {
    pub const ALL: [TlsKind; 4] = [TlsKind::None, TlsKind::Auth, TlsKind::Crypt, TlsKind::CryptV2];
}

impl fmt::Display for TlsKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self {
            TlsKind::None => t!("none"),
            TlsKind::Auth => "tls-auth".to_owned(),
            TlsKind::Crypt => "tls-crypt".to_owned(),
            TlsKind::CryptV2 => "tls-crypt-v2".to_owned(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Whatever OpenVPN does by itself: since version 2.5, no compression.
    Unset,
    /// OpenVPN's `compress` without an algorithm: the server may choose one.
    Server,
    Lzo,
    Lz4,
    Lz4V2,
    /// The outdated `comp-lzo`, which changes the packets even when it is `no`.
    OldLzo,
    OldLzoAdaptive,
    OldLzoNo,
}

impl Compression {
    pub const ALL: [Compression; 8] = [
        Compression::Unset,
        Compression::Server,
        Compression::Lzo,
        Compression::Lz4,
        Compression::Lz4V2,
        Compression::OldLzo,
        Compression::OldLzoAdaptive,
        Compression::OldLzoNo,
    ];

    /// Whether data may really be compressed, which can give away its content.
    pub fn compresses(self) -> bool {
        !matches!(self, Compression::Unset | Compression::OldLzoNo)
    }
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self {
            Compression::Unset => t!("none"),
            Compression::Server => "compress".to_owned(),
            Compression::Lzo => "compress lzo".to_owned(),
            Compression::Lz4 => "compress lz4".to_owned(),
            Compression::Lz4V2 => "compress lz4-v2".to_owned(),
            Compression::OldLzo => "comp-lzo yes".to_owned(),
            Compression::OldLzoAdaptive => "comp-lzo adaptive".to_owned(),
            Compression::OldLzoNo => "comp-lzo no".to_owned(),
        })
    }
}

/// `HOST`, `HOST:PORT` or `HOST:PORT:PROTOCOL`. The port can be left empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gateway {
    pub host: String,
    pub port: Option<u16>,
    pub protocol: Option<&'static str>,
}

const PROTOCOLS: [&str; 6] = ["udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"];

/// OpenVPN also knows `tcp-client`, `tcp4-client` and `tcp6-client`.
pub fn protocol(text: &str) -> Option<&'static str> {
    let text = text.to_ascii_lowercase();
    let text = text.strip_suffix("-client").unwrap_or(&text);
    PROTOCOLS.into_iter().find(|protocol| *protocol == text)
}

/// A host name or an address. An address may name its interface, as in `fe80::1%eth0`.
///
/// It becomes an argument of OpenVPN, so it must not look like an option. The same goes
/// for the other values here.
pub fn is_host(host: &str) -> bool {
    let plain = host.split('%').next().unwrap_or_default();
    let is_name = |text: &str| text.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    (is_host_name(host) && !host.starts_with('-'))
        || (plain.parse::<Ipv6Addr>().is_ok()
            && host.split('%').count() <= 2
            && host.split('%').nth(1).is_none_or(is_name))
}

impl fmt::Display for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Gateway { host, port, protocol } = self;
        if host.contains(':') {
            write!(f, "[{host}]")?
        } else {
            f.write_str(host)?
        }
        match (port, protocol) {
            (None, None) => Ok(()),
            (Some(port), None) => write!(f, ":{port}"),
            (None, Some(protocol)) => write!(f, "::{protocol}"),
            (Some(port), Some(protocol)) => write!(f, ":{port}:{protocol}"),
        }
    }
}

impl FromStr for Gateway {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid = || t!("invalid-gateway", value = text);
        let (host, rest) = match text.strip_prefix('[').and_then(|text| text.split_once(']')) {
            Some((address, rest)) if address.contains(':') => (address, rest),
            Some(_) => return Err(invalid()),
            // An address without brackets has no room for a port.
            None if text.parse::<Ipv6Addr>().is_ok() => (text, ""),
            None => text.split_at(text.find(':').unwrap_or(text.len())),
        };
        if !is_host(host) {
            return Err(invalid());
        }
        let mut gateway = Self { host: host.to_owned(), port: None, protocol: None };
        if rest.is_empty() {
            return Ok(gateway);
        }
        let mut parts = rest.strip_prefix(':').ok_or_else(invalid)?.split(':');
        if let Some(port) = parts.next().filter(|port| !port.is_empty()) {
            gateway.port = Some(port_number(port).ok_or_else(invalid)?);
        }
        if let Some(text) = parts.next().filter(|text| !text.is_empty()) {
            gateway.protocol = Some(protocol(text).ok_or_else(invalid)?);
        }
        if parts.next().is_some() { Err(invalid()) } else { Ok(gateway) }
    }
}

/// The name that the server's certificate must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerName {
    pub kind: NameKind,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind {
    Name,
    Prefix,
    Subject,
}

impl NameKind {
    const ALL: [NameKind; 3] = [NameKind::Name, NameKind::Prefix, NameKind::Subject];

    /// OpenVPN's word for it.
    pub fn word(self) -> &'static str {
        match self {
            NameKind::Name => "name",
            NameKind::Prefix => "name-prefix",
            NameKind::Subject => "subject",
        }
    }

    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }
}

/// The form that NetworkManager stores, such as `name:vpn.example.com`.
impl fmt::Display for ServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind.word(), self.name)
    }
}

/// Reads a name with or without its kind.
pub fn parse_server_name(text: &str) -> Result<ServerName, String> {
    let kind =
        text.split_once(':').and_then(|(word, name)| Some((NameKind::from_word(word)?, name)));
    let (kind, name) = kind.unwrap_or((NameKind::Name, text));
    if name.is_empty() || name.starts_with('-') || name.contains(char::is_control) {
        return Err(t!("invalid-server-name"));
    }
    Ok(ServerName { kind, name: name.to_owned() })
}

pub fn parse_gateways(text: &str) -> Result<Vec<Gateway>, String> {
    items(text).map(str::parse).collect()
}

/// The name of a cipher or digest, as OpenVPN and OpenSSL write them.
pub fn parse_algorithm(text: &str) -> Result<String, String> {
    let known = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if text.is_empty() || !text.chars().all(known) || text.starts_with('-') {
        return Err(t!("invalid-algorithm", value = text));
    }
    Ok(text.to_owned())
}

/// A list with colons, as OpenVPN writes it, or with commas. A question mark means that
/// the cipher may be missing.
pub fn parse_ciphers(text: &str) -> Result<Vec<String>, String> {
    let all = text.split(':').flat_map(items);
    all.map(|name| parse_algorithm(name.strip_prefix('?').unwrap_or(name)).map(|_| name.to_owned()))
        .collect()
}

/// The path of a certificate or key. Only a full path means the same to NetworkManager.
pub fn parse_key_file(text: &str) -> Result<KeyFile, String> {
    let path = match (text.strip_prefix("~/"), std::env::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => Path::new(text).to_owned(),
    };
    if !path.is_absolute() {
        return Err(t!("invalid-path", value = text));
    }
    Ok(KeyFile::Path(path))
}

/// Whether an algorithm is known to be too weak today. `name` can have any case.
pub fn is_weak(name: &str) -> bool {
    let name = name.trim_start_matches('?').to_ascii_uppercase();
    let weak_start = ["BF-", "DES", "CAST5", "RC2", "RC4", "IDEA", "SEED", "RSA-MD", "RSA-SHA1"];
    weak_start.iter().any(|start| name.starts_with(start))
        || ["MD4", "MD5", "SHA", "SHA1", "SHA-1", "RIPEMD160", "NONE"].contains(&name.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateways() {
        for text in [
            "vpn.example.com",
            "vpn.example.com:443",
            "vpn.example.com:443:tcp",
            "vpn.example.com::udp6",
            "[2001:db8::1]:1194:udp",
            "[2001:db8::1]",
            "192.0.2.1:1194",
        ] {
            assert_eq!(text.parse::<Gateway>().unwrap().to_string(), text);
        }
        assert_eq!("2001:db8::1".parse::<Gateway>().unwrap().to_string(), "[2001:db8::1]");
        assert_eq!("a:1:tcp-client".parse::<Gateway>().unwrap().protocol, Some("tcp"));
        for bad in ["", "a b", "a:0", "a:70000", "a:1:icmp", "a:1:udp:x", "[a]:1", "-x", "a,b"] {
            assert!(bad.parse::<Gateway>().is_err(), "{bad}");
        }
        assert_eq!(parse_gateways("a:1, b").unwrap().len(), 2);
    }

    #[test]
    fn server_names() {
        for (text, expected) in [
            ("vpn.example.com", "name:vpn.example.com"),
            ("name-prefix:vpn-", "name-prefix:vpn-"),
            ("subject:C=NL, CN=a:b", "subject:C=NL, CN=a:b"),
            ("C=NL, CN=a:b", "name:C=NL, CN=a:b"),
        ] {
            assert_eq!(parse_server_name(text).unwrap().to_string(), expected);
        }
        for bad in ["name:", "--up", "subject:--up", "a\nb"] {
            assert!(parse_server_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn algorithms() {
        assert_eq!(parse_ciphers("AES-256-GCM:?X, B").unwrap(), ["AES-256-GCM", "?X", "B"]);
        assert!(parse_ciphers("AES;rm").is_err());
        for weak in ["BF-CBC", "DES-EDE3-CBC", "sha1", "MD5", "none"] {
            assert!(is_weak(weak), "{weak}");
        }
        for good in ["AES-128-CBC", "CHACHA20-POLY1305", "SHA256", "SHA512"] {
            assert!(!is_weak(good), "{good}");
        }
    }

    #[test]
    fn passwords_do_not_show_in_debug_output() {
        let profile = OvpnProfile {
            password: Password::Stored(Zeroizing::new("hunter2".into())),
            key: Some(KeyFile::Inline { name: "client.key", content: b"hunter2".to_vec().into() }),
            ..OvpnProfile::default()
        };
        assert!(!format!("{profile:?}").contains("hunter2"));
        assert!(!format!("{profile:?}").contains("104, 117"));
    }
}
