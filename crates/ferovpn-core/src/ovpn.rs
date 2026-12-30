//! Import of `.ovpn` files.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ipnet::{IpNet, Ipv4Net};
use zeroize::Zeroizing;

use crate::check::{Field, Finding};
use crate::import::{Dropped, Import};
use crate::openvpn::{
    Auth, CodePrompt, Compression, Gateway, KeyFile, NameKind, OvpnProfile, TlsKind, is_host,
    is_weak, parse_algorithm, parse_ciphers, parse_server_name, protocol,
};
use crate::profile::{Config, Draft};
use crate::t;
use crate::text::clean;
use crate::wireguard::{is_interface_name, parse_mtu, parse_net, parse_port};

/// Options that need nothing: NetworkManager or its plugin always does this, or decides it
/// itself, or it changes only what is logged or how a server behaves.
const NOTHING_TO_DO: [&str; 31] = [
    "auth-nocache",
    "auth-retry",
    "client",
    "explicit-exit-notify",
    "group",
    "ifconfig-noexec",
    "ifconfig-nowarn",
    "log",
    "log-append",
    "mute",
    "mute-replay-warnings",
    "nobind",
    "persist-key",
    "persist-local-ip",
    "persist-remote-ip",
    "persist-tun",
    "pull",
    "resolv-retry",
    "route-delay",
    "route-method",
    "route-metric",
    "script-security",
    "setenv-safe",
    "status",
    "suppress-timestamps",
    "tls-client",
    "tun-ipv6",
    "up-delay",
    "up-restart",
    "user",
    "verb",
];

/// Options that run a program or load code. FeroVPN never does, and shows what it would be.
const PROGRAMS: [&str; 17] = [
    "askpass",
    "auth-user-pass-verify",
    "client-connect",
    "client-disconnect",
    "config",
    "dns-updown",
    "down",
    "engine",
    "ipchange",
    "iproute",
    "learn-address",
    "plugin",
    "providers",
    "route-pre-down",
    "route-up",
    "tls-verify",
    "up",
];

/// These options have no value of their own and are on when they are there.
const SWITCHES: [&str; 5] =
    ["allow-pull-fqdn", "float", "push-peer-info", "remote-random", "remote-random-hostname"];

/// Options whose only value is a number, with NetworkManager's name for them.
const NUMBERS: [(&str, &str); 8] = [
    ("connect-timeout", "connect-timeout"),
    ("fragment", "fragment-size"),
    ("mssfix", "mssfix"),
    ("ping", "ping"),
    ("ping-exit", "ping-exit"),
    ("ping-restart", "ping-restart"),
    ("reneg-sec", "reneg-seconds"),
    ("server-poll-timeout", "connect-timeout"),
];

/// Reads the text of a file. `name` becomes the name of the profile.
pub fn parse(text: &str, name: &str, folder: Option<&Path>) -> Import {
    let mut parser = Parser {
        folder,
        profile: OvpnProfile { server_certificate: false, ..OvpnProfile::default() },
        findings: Vec::new(),
        dropped: Vec::new(),
        seen: Seen::default(),
    };
    parser.lines(text);
    parser.finish(name)
}

/// The field with a private or shared key that was in the file itself.
pub(crate) fn field_of_inline_key(profile: &OvpnProfile) -> Option<Field> {
    let inline = |file: &Option<KeyFile>| matches!(file, Some(KeyFile::Inline { .. }));
    [
        (Field::Key, &profile.key),
        (Field::StaticKey, &profile.static_key.file),
        (Field::TlsKey, &profile.tls_key.file),
    ]
    .into_iter()
    .find_map(|(field, file)| inline(file).then_some(field))
}

/// What only counts at the end of the file.
#[derive(Default)]
struct Seen {
    password: bool,
    redirect_gateway: bool,
    /// A direction for keys that have none of their own.
    key_direction: Option<u8>,
    fallback_cipher: bool,
}

enum Problem {
    Invalid(Option<Field>, String),
    /// The value of an option that we do not know might be a secret.
    NotSupported {
        show_value: bool,
    },
}

/// Something is wrong with the value, or this value of it is not supported.
const UNSUPPORTED_VALUE: Problem = Problem::NotSupported { show_value: true };

type Outcome = Result<(), Problem>;

struct Parser<'a> {
    folder: Option<&'a Path>,
    profile: OvpnProfile,
    findings: Vec<Finding>,
    dropped: Vec<Dropped>,
    seen: Seen,
}

/// A `<connection>` block: one gateway with settings of its own.
#[derive(Default)]
struct Connection {
    gateways: Vec<Gateway>,
    port: Option<u16>,
    protocol: Option<&'static str>,
}

impl Parser<'_> {
    fn lines(&mut self, text: &str) {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut lines = text.lines().enumerate();
        let mut connection: Option<Connection> = None;
        while let Some((index, line)) = lines.next() {
            let number = index + 1;
            let words = match words(line) {
                Ok(words) => words,
                Err(message) => {
                    self.error(number, None, message);
                    continue;
                }
            };
            let words: Vec<_> = words.iter().map(|word| word.as_str()).collect();
            let result = match &words[..] {
                [] => Ok(()),
                ["<connection>"] => {
                    connection = Some(Connection::default());
                    Ok(())
                }
                ["</connection>"] => {
                    if let Some(block) = connection.take() {
                        let (port, protocol) = (block.port, block.protocol);
                        self.profile.gateways.extend(block.gateways.into_iter().map(|gateway| {
                            Gateway {
                                port: gateway.port.or(port),
                                protocol: gateway.protocol.or(protocol),
                                ..gateway
                            }
                        }));
                    }
                    Ok(())
                }
                [tag] if tag.starts_with('<') && tag.ends_with('>') => {
                    let name = &tag[1..tag.len() - 1];
                    let end = format!("</{name}>");
                    let mut content = Zeroizing::new(String::with_capacity(text.len()));
                    let mut closed = false;
                    for (_, line) in lines.by_ref() {
                        if line.trim_start().starts_with(&end) {
                            closed = true;
                            break;
                        }
                        content.push_str(line);
                        content.push('\n');
                    }
                    if closed {
                        self.block(name, content)
                    } else {
                        Err(Problem::Invalid(None, t!("block-without-end", name = end)))
                    }
                }
                [name, values @ ..] => {
                    let name = name.strip_prefix("--").unwrap_or(name);
                    match &mut connection {
                        Some(block) => self.connection_option(block, name, values),
                        None => self.option(name, values),
                    }
                }
            };
            match result {
                Ok(()) => {}
                Err(Problem::Invalid(field, message)) => self.error(number, field, message),
                Err(Problem::NotSupported { show_value }) => {
                    let setting = if show_value { words.join(" ") } else { words[0].to_owned() };
                    self.dropped.push(Dropped { line: number, setting: clean(&setting) });
                }
            }
        }
        if connection.is_some() {
            let message = t!("block-without-end", name = "</connection>");
            self.error(text.lines().count(), None, message);
        }
    }

    fn error(&mut self, line: usize, field: Option<Field>, message: String) {
        self.findings.push(Finding { line: Some(line), ..Finding::error(field, message) });
    }

    fn connection_option(
        &mut self,
        block: &mut Connection,
        name: &str,
        values: &[&str],
    ) -> Outcome {
        match (name, values) {
            ("remote", _) => block.gateways.push(gateway(values)?),
            ("port" | "rport", [port]) => block.port = Some(parsed(Field::Port, parse_port(port))?),
            ("proto", [text]) => block.protocol = Some(known_protocol(text)?),
            // A proxy or limit for one gateway only has no place in NetworkManager.
            _ if NOTHING_TO_DO.contains(&name) => {}
            _ => return Err(UNSUPPORTED_VALUE),
        }
        Ok(())
    }

    fn option(&mut self, name: &str, values: &[&str]) -> Outcome {
        let folder = self.folder;
        let file = |field, path| key_file(folder, field, path);
        let profile = &mut self.profile;
        match (name, values) {
            ("remote", _) => profile.gateways.push(gateway(values)?),
            ("port" | "rport", [port]) => {
                profile.port = Some(parsed(Field::Port, parse_port(port))?);
            }
            ("proto", [text]) => match known_protocol(text)? {
                "udp" => profile.tcp = false,
                "tcp" => profile.tcp = true,
                // Only a gateway can say which kind of address to use.
                other => {
                    profile.tcp = other.starts_with("tcp");
                    return Err(UNSUPPORTED_VALUE);
                }
            },
            ("dev", [device]) => return self.device(device),
            ("dev-type", [kind @ ("tun" | "tap")]) => {
                profile.options.insert("dev-type", (*kind).to_owned());
            }

            // Logging in.
            ("auth-user-pass", []) => self.seen.password = true,
            ("auth-user-pass", [_]) => {
                self.seen.password = true;
                // The login stays in that file, which the user should know.
                return Err(UNSUPPORTED_VALUE);
            }
            ("static-challenge", [text, echo @ ("0" | "1"), format @ ..]) => {
                let joined = match format {
                    [] | ["scrv1"] => false,
                    ["concat"] => true,
                    _ => return Err(UNSUPPORTED_VALUE),
                };
                let (text, echo) = (clean(text), *echo == "1");
                profile.code = Some(CodePrompt { text, echo, joined });
            }

            // Certificates and keys. The content of a block follows by itself.
            (_, ["[inline]", ..]) => {}
            ("ca", [path]) => profile.ca = Some(file(Field::Ca, path)?),
            ("cert", [path]) => profile.certificate = Some(file(Field::Certificate, path)?),
            ("key", [path]) => profile.key = Some(file(Field::Key, path)?),
            ("pkcs12", [path]) => {
                let file = file(Field::Certificate, path)?;
                self.pkcs12(file);
            }
            ("secret", [path, direction @ ..]) => {
                profile.static_key.direction = key_direction(Field::StaticKey, direction)?;
                profile.static_key.file = Some(file(Field::StaticKey, path)?);
            }
            ("tls-auth", [path, direction @ ..]) => {
                profile.tls_key.direction = key_direction(Field::TlsKey, direction)?;
                let file = file(Field::TlsKey, path)?;
                self.tls_key(TlsKind::Auth, file);
            }
            ("tls-crypt", [path]) => {
                let file = file(Field::TlsKey, path)?;
                self.tls_key(TlsKind::Crypt, file);
            }
            ("tls-crypt-v2", [path]) => {
                let file = file(Field::TlsKey, path)?;
                self.tls_key(TlsKind::CryptV2, file);
            }
            ("key-direction", _) => {
                self.seen.key_direction = key_direction(Field::TlsKey, values)?;
            }
            ("extra-certs", [path]) => {
                let file = file(Field::Certificate, path)?;
                self.profile.option_files.insert("extra-certs", file);
            }
            ("crl-verify", [path]) => {
                let file = file(Field::Ca, path)?;
                self.profile.option_files.insert("crl-verify-file", file);
            }

            // Recognising the server.
            ("remote-cert-tls", ["server"]) => profile.server_certificate = true,
            ("verify-x509-name", [name, kind @ ..]) => {
                let kind = match kind {
                    [] => Some(NameKind::Subject),
                    [word] => NameKind::from_word(word),
                    _ => None,
                };
                let Some(kind) = kind else { return Err(UNSUPPORTED_VALUE) };
                let name = parse_server_name(&format!("{}:{name}", kind.word()));
                profile.server_name = Some(parsed(Field::ServerName, name)?);
            }
            // OpenVPN 2.4 replaced it with this.
            ("tls-remote", [name]) => {
                let name = parse_server_name(&format!("name:{name}"));
                profile.server_name = Some(parsed(Field::ServerName, name)?);
            }

            // Encryption.
            ("data-ciphers" | "ncp-ciphers", [list]) => {
                profile.data_ciphers = parsed(Field::DataCiphers, parse_ciphers(list))?;
            }
            ("data-ciphers-fallback", [name]) => {
                self.seen.fallback_cipher = true;
                profile.cipher = parsed(Field::Cipher, parse_algorithm(name))?;
            }
            ("cipher", [_]) if self.seen.fallback_cipher => {}
            ("cipher", [name]) => profile.cipher = parsed(Field::Cipher, parse_algorithm(name))?,
            ("auth", [name]) => profile.digest = parsed(Field::Digest, parse_algorithm(name))?,
            ("tls-cipher", [list]) => {
                let names = parsed(None, parse_ciphers(list))?;
                profile.options.insert("tls-cipher", names.join(":"));
            }
            ("tls-version-min", [version, rest @ ..]) if is_tls_version(version) => {
                match rest {
                    [] => {}
                    ["or-highest"] => {
                        let key = "tls-version-min-or-highest";
                        profile.options.insert(key, "yes".to_owned());
                    }
                    _ => return Err(UNSUPPORTED_VALUE),
                }
                profile.options.insert("tls-version-min", (*version).to_owned());
            }
            ("tls-version-max", [version]) if is_tls_version(version) => {
                profile.options.insert("tls-version-max", (*version).to_owned());
            }

            // The tunnel.
            ("compress", algorithm) => {
                profile.compression = match algorithm {
                    [] => Compression::Server,
                    ["lzo"] => Compression::Lzo,
                    ["lz4"] => Compression::Lz4,
                    ["lz4-v2"] => Compression::Lz4V2,
                    _ => return Err(UNSUPPORTED_VALUE),
                };
            }
            ("comp-lzo", mode) => {
                profile.compression = match mode {
                    [] | ["adaptive"] => Compression::OldLzoAdaptive,
                    ["yes"] => Compression::OldLzo,
                    ["no"] => Compression::OldLzoNo,
                    _ => return Err(UNSUPPORTED_VALUE),
                };
            }
            ("allow-compression", [mode @ ("yes" | "no" | "asym")]) => {
                profile.options.insert("allow-compression", (*mode).to_owned());
            }
            ("tun-mtu", [mtu]) => profile.mtu = Some(parsed(Field::Mtu, parse_mtu(mtu))?),
            ("mssfix", []) => drop(profile.options.insert("mssfix", "yes".to_owned())),
            ("mtu-disc", [mode @ ("no" | "maybe" | "yes")]) => {
                profile.options.insert("mtu-disc", (*mode).to_owned());
            }
            ("keepalive", [ping, restart]) => {
                let (ping, restart) = (number(ping)?, number(restart)?);
                profile.options.insert("ping", ping);
                profile.options.insert("ping-restart", restart);
            }
            ("ifconfig", [local, remote])
                if [local, remote].iter().all(|ip| ip.parse::<IpAddr>().is_ok()) =>
            {
                profile.options.insert("local-ip", (*local).to_owned());
                profile.options.insert("remote-ip", (*remote).to_owned());
            }

            // Which traffic goes into it.
            ("redirect-gateway" | "redirect-private", _) => {
                self.seen.redirect_gateway |= name == "redirect-gateway";
            }
            ("pull-filter", ["ignore" | "reject", what]) if *what == "redirect-gateway" => {
                profile.all_traffic = false;
            }
            ("route", _) => return self.route(values),
            ("route-ipv6", [net]) => {
                profile.routes.push(parsed(None, parse_net(net))?.trunc());
            }

            // Proxies.
            ("http-proxy", [host, port, rest @ ..]) => {
                self.proxy("http", host, port)?;
                // Their login can be in a file, which nobody else reads.
                if !matches!(rest, [] | ["auto"] | ["none"]) {
                    return Err(UNSUPPORTED_VALUE);
                }
            }
            ("socks-proxy", [host]) => return self.proxy("socks", host, "1080"),
            ("socks-proxy", [host, port, rest @ ..]) => {
                self.proxy("socks", host, port)?;
                if !rest.is_empty() {
                    return Err(UNSUPPORTED_VALUE);
                }
            }
            ("http-proxy-retry" | "socks-proxy-retry", _) => {
                profile.options.insert("proxy-retry", "yes".to_owned());
            }

            // An option for versions of OpenVPN that know it. The others ignore it.
            ("setenv", ["opt", name, values @ ..]) => {
                if let Err(Problem::NotSupported { show_value: true }) = self.option(name, values) {
                    return Err(UNSUPPORTED_VALUE);
                }
            }
            // For scripts, unless the server gets to see it.
            ("setenv", [name, ..]) if !name.starts_with("UV_") => {}

            _ if SWITCHES.contains(&name) => {
                let key = SWITCHES.into_iter().find(|switch| *switch == name);
                profile.options.extend(key.map(|key| (key, "yes".to_owned())));
            }
            (_, [value]) if NUMBERS.iter().any(|(option, _)| *option == name) => {
                let value = number(value)?;
                let key = NUMBERS.into_iter().find(|(option, _)| *option == name);
                profile.options.extend(key.map(|(_, key)| (key, value)));
            }
            _ if NOTHING_TO_DO.contains(&name) => {}
            _ => return Err(Problem::NotSupported { show_value: is_known(name) }),
        }
        Ok(())
    }

    /// What stood between `<name>` and `</name>`.
    fn block(&mut self, name: &str, content: Zeroizing<String>) -> Outcome {
        let inline = |name| KeyFile::Inline { name, content: content.as_bytes().to_vec().into() };
        let profile = &mut self.profile;
        match name {
            "ca" => profile.ca = Some(inline("ca.crt")),
            "cert" => profile.certificate = Some(inline("client.crt")),
            "key" => profile.key = Some(inline("client.key")),
            "secret" => profile.static_key.file = Some(inline("static.key")),
            "tls-auth" => self.tls_key(TlsKind::Auth, inline("tls-auth.key")),
            "tls-crypt" => self.tls_key(TlsKind::Crypt, inline("tls-crypt.key")),
            "tls-crypt-v2" => self.tls_key(TlsKind::CryptV2, inline("tls-crypt-v2.key")),
            "extra-certs" => {
                profile.option_files.insert("extra-certs", inline("extra.crt"));
            }
            "crl-verify" => {
                profile.option_files.insert("crl-verify-file", inline("crl.pem"));
            }
            "pkcs12" => {
                let base64: Zeroizing<String> =
                    Zeroizing::new(content.chars().filter(|c| !c.is_whitespace()).collect());
                let invalid = |_| Problem::Invalid(Some(Field::Certificate), t!("invalid-pkcs12"));
                let content = STANDARD.decode(base64.as_bytes()).map_err(invalid)?.into();
                self.pkcs12(KeyFile::Inline { name: "client.p12", content });
            }
            "auth-user-pass" => {
                self.seen.password = true;
                let mut lines = content.lines().map(str::trim);
                if let Some(user) = lines.next() {
                    profile.user = clean(user);
                }
                // The user decides whether to store the password, so it is not taken over.
                if lines.next().is_some_and(|password| !password.is_empty()) {
                    return Err(Problem::NotSupported { show_value: false });
                }
            }
            // Only a server uses it.
            "dh" => {}
            _ => return Err(Problem::NotSupported { show_value: false }),
        }
        Ok(())
    }

    fn pkcs12(&mut self, file: KeyFile) {
        // It normally has the authority's certificate too.
        self.profile.ca.get_or_insert_with(|| file.clone());
        self.profile.certificate = Some(file.clone());
        self.profile.key = Some(file);
    }

    fn tls_key(&mut self, kind: TlsKind, file: KeyFile) {
        self.profile.tls_kind = kind;
        self.profile.tls_key.file = Some(file);
    }

    fn device(&mut self, device: &str) -> Outcome {
        if !is_interface_name(device) || device.starts_with('-') {
            return Err(UNSUPPORTED_VALUE);
        }
        if device != "tun" {
            self.profile.options.insert("dev", device.to_owned());
        }
        Ok(())
    }

    fn proxy(&mut self, kind: &str, host: &str, port: &str) -> Outcome {
        if !is_host(host) {
            return Err(UNSUPPORTED_VALUE);
        }
        let port = parsed(None, parse_port(port))?;
        let options = &mut self.profile.options;
        options.insert("proxy-type", kind.to_owned());
        options.insert("proxy-server", host.to_owned());
        options.insert("proxy-port", port.to_string());
        Ok(())
    }

    /// `route NETWORK [NETMASK [GATEWAY [METRIC]]]`
    fn route(&mut self, values: &[&str]) -> Outcome {
        let (network, rest) = values.split_first().ok_or(UNSUPPORTED_VALUE)?;
        let mask = rest.first().copied().filter(|mask| *mask != "default");
        // Another gateway than the tunnel, or a name that OpenVPN looks up.
        let elsewhere = rest.get(1).is_some_and(|via| !matches!(*via, "vpn_gateway" | "default"));
        let network: Option<Ipv4Addr> = network.parse().ok();
        let mask: Option<Ipv4Addr> = mask.unwrap_or("255.255.255.255").parse().ok();
        let net = network.zip(mask).and_then(|(net, mask)| Ipv4Net::with_netmask(net, mask).ok());
        match net {
            Some(_) if elsewhere => return Err(UNSUPPORTED_VALUE),
            Some(net) if net.prefix_len() == 0 => self.seen.redirect_gateway = true,
            Some(net) => self.profile.routes.push(IpNet::V4(net.trunc())),
            None => return Err(UNSUPPORTED_VALUE),
        }
        Ok(())
    }

    fn finish(mut self, name: &str) -> Import {
        let profile = &mut self.profile;
        profile.auth = if self.seen.password {
            if profile.certificate.is_some() { Auth::Both } else { Auth::Password }
        } else if profile.static_key.file.is_some() {
            Auth::StaticKey
        } else {
            Auth::Certificate
        };
        if let Some(direction) = self.seen.key_direction {
            for key in [&mut profile.static_key, &mut profile.tls_key] {
                key.direction.get_or_insert(direction);
            }
        }
        // Older versions of the plugin would offer the server nothing but this one cipher,
        // and newer ones would not offer it at all.
        if profile.auth != Auth::StaticKey
            && !profile.cipher.is_empty()
            && profile.data_ciphers.is_empty()
        {
            profile.data_ciphers = vec!["AES-256-GCM".to_owned(), "AES-128-GCM".to_owned()];
            let cipher = profile.cipher.to_ascii_uppercase();
            if !is_weak(&cipher) && !profile.data_ciphers.contains(&cipher) {
                profile.data_ciphers.push(cipher);
            }
        }
        if profile.all_traffic && !self.seen.redirect_gateway {
            self.findings.push(Finding::warning(Field::AllTraffic, t!("all-traffic-by-default")));
        }
        let config = Config::OpenVpn(self.profile.into());
        let draft = Draft { name: name.to_owned(), autoconnect: false, config };
        Import { draft, findings: self.findings, dropped: self.dropped }
    }
}

/// Whether the value of an option that is not carried over is harmless to show.
fn is_known(name: &str) -> bool {
    let shown = [
        "auth-user-pass",
        "allow-recursive-routing",
        "bind",
        "block-ipv6",
        "block-outside-dns",
        "comp-noadapt",
        "connect-retry",
        "connect-retry-max",
        "daemon",
        "dhcp-option",
        "dns",
        "ignore-unknown-option",
        "inactive",
        "keysize",
        "local",
        "lport",
        "max-routes",
        "ncp-disable",
        "ns-cert-type",
        "peer-fingerprint",
        "pull-filter",
        "register-dns",
        "remote-cert-eku",
        "remote-cert-ku",
        "remote-cert-tls",
        "replay-window",
        "route-gateway",
        "route-ipv6",
        "route-nopull",
        "sndbuf",
        "rcvbuf",
        "tls-groups",
        "tls-ciphersuites",
        "tls-timeout",
        "topology",
        "tran-window",
        "win-sys",
        "windows-driver",
    ];
    PROGRAMS.contains(&name) || shown.contains(&name)
}

fn parsed<T>(field: impl Into<Option<Field>>, result: Result<T, String>) -> Result<T, Problem> {
    result.map_err(|message| Problem::Invalid(field.into(), message))
}

/// A path in the file, as a full path. It is shown before anything is saved.
fn key_file(folder: Option<&Path>, field: Field, path: &str) -> Result<KeyFile, Problem> {
    let full = folder.unwrap_or(Path::new("")).join(path);
    if !full.is_absolute() {
        return Err(Problem::Invalid(Some(field), t!("invalid-path", value = path)));
    }
    Ok(KeyFile::Path(full))
}

/// `remote HOST [PORT [PROTOCOL]]`
fn gateway(values: &[&str]) -> Result<Gateway, Problem> {
    let [host, rest @ ..] = values else { return Err(UNSUPPORTED_VALUE) };
    if !is_host(host) {
        let message = t!("invalid-gateway", value = host);
        return Err(Problem::Invalid(Some(Field::Gateways), message));
    }
    let port = rest.first().map(|port| parsed(Field::Gateways, parse_port(port)));
    let protocol = rest.get(1).map(|text| known_protocol(text));
    Ok(Gateway {
        host: (*host).to_owned(),
        port: port.transpose()?,
        protocol: protocol.transpose()?,
    })
}

fn known_protocol(text: &str) -> Result<&'static str, Problem> {
    protocol(text).ok_or_else(|| {
        Problem::Invalid(Some(Field::Protocol), t!("invalid-protocol", value = text))
    })
}

fn key_direction(field: Field, values: &[&str]) -> Result<Option<u8>, Problem> {
    match values {
        [] => Ok(None),
        ["0"] => Ok(Some(0)),
        ["1"] => Ok(Some(1)),
        // The file can also be followed by an algorithm, which nothing uses any more.
        _ => Err(Problem::Invalid(Some(field), t!("invalid-direction"))),
    }
}

fn number(text: &str) -> Result<String, Problem> {
    let number = text.parse::<u32>().ok().filter(|number| *number <= i32::MAX as u32);
    number.map(|number| number.to_string()).ok_or(UNSUPPORTED_VALUE)
}

fn is_tls_version(text: &str) -> bool {
    matches!(text, "1.0" | "1.1" | "1.2" | "1.3")
}

/// Splits a line as OpenVPN does: with quotes, backslashes and comments.
fn words(line: &str) -> Result<Vec<Zeroizing<String>>, String> {
    let mut words = Vec::new();
    let mut word: Option<Zeroizing<String>> = None;
    let mut quote = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        // Inside single quotes, a backslash is a normal character.
        if c == '\\' && quote != Some('\'') {
            let next = chars.next().filter(|c| *c == '\\' || *c == '"' || c.is_ascii_whitespace());
            word.get_or_insert_default().push(next.ok_or_else(|| t!("bad-backslash"))?);
            continue;
        }
        match quote {
            Some(q) if q == c => {
                quote = None;
                words.push(word.take().unwrap_or_default());
            }
            Some(_) => word.get_or_insert_default().push(c),
            None if c.is_ascii_whitespace() => words.extend(word.take()),
            None if word.is_none() && matches!(c, '#' | ';') => break,
            None if word.is_none() && matches!(c, '"' | '\'') => {
                quote = Some(c);
                word = Some(Zeroizing::default());
            }
            None => word.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return Err(t!("quote-without-end"));
    }
    words.extend(word);
    Ok(words)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const FILE: &str = include_str!("../testdata/office.ovpn");

    fn read(text: &str) -> (OvpnProfile, Import) {
        let import = parse(text, "office", Some(Path::new("/home/jdoe")));
        (import.draft.config.openvpn().unwrap().clone(), import)
    }

    fn dropped(text: &str) -> Vec<(usize, String)> {
        read(text).1.dropped.into_iter().map(|d| (d.line, d.setting)).collect()
    }

    #[test]
    fn a_full_file() {
        let (profile, import) = read(FILE);
        assert_eq!(import.findings, []);
        let gateways: Vec<_> = profile.gateways.iter().map(ToString::to_string).collect();
        assert_eq!(
            gateways,
            ["vpn.example.com:1194:udp", "vpn2.example.com:443:tcp", "[2001:db8::1]:1195:udp6"]
        );
        assert_eq!((profile.auth, profile.tcp), (Auth::Both, false));
        let code = profile.code.unwrap();
        assert_eq!((code.text.as_str(), code.echo, code.joined), ("Enter your code", true, false));
        for (file, name, start) in [
            (&profile.ca, "ca.crt", "-----BEGIN CERTIFICATE"),
            (&profile.certificate, "client.crt", "-----BEGIN CERTIFICATE"),
            (&profile.key, "client.key", "-----BEGIN PRIVATE KEY"),
            (&profile.tls_key.file, "tls-auth.key", "#"),
        ] {
            let Some(KeyFile::Inline { name: found, content }) = file else { panic!("{name}") };
            assert_eq!(*found, name);
            assert!(content.starts_with(start.as_bytes()), "{name}");
        }
        assert_eq!((profile.tls_kind, profile.tls_key.direction), (TlsKind::Auth, Some(1)));
        assert_eq!(profile.data_ciphers, ["AES-256-GCM", "AES-128-GCM", "AES-256-CBC"]);
        assert_eq!((profile.digest.as_str(), profile.mtu), ("SHA256", Some(1400)));
        assert!(profile.server_certificate);
        assert_eq!(profile.server_name.unwrap().to_string(), "name:vpn.example.com");
        assert_eq!(crate::review::join(&profile.routes), "10.8.0.0/16, fd00::/64");
        let options: Vec<_> = profile.options.iter().map(|(k, v)| format!("{k}={v}")).collect();
        assert_eq!(options, ["float=yes", "ping=10", "ping-restart=60", "tls-version-min=1.2"]);
    }

    #[test]
    fn nothing_is_dropped_silently() {
        let expected = [
            (13, "up /etc/openvpn/update-resolv-conf"),
            (14, "x-token"),
            (15, "route 10.9.0.0 255.255.0.0 net_gateway"),
        ];
        let found = dropped(FILE);
        let expected: Vec<_> =
            expected.iter().map(|(line, text)| (*line, text.to_string())).collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn where_a_password_comes_from() {
        // The file with the login is neither read nor forgotten.
        let (profile, _) = read("client\nauth-user-pass login.txt\nca ca.crt");
        assert_eq!(profile.auth, Auth::Password);
        assert_eq!(dropped("auth-user-pass login.txt"), [(1, "auth-user-pass login.txt".into())]);

        let text = "<auth-user-pass>\njdoe\nhunter2\n</auth-user-pass>";
        let (profile, import) = read(text);
        assert_eq!(profile.user, "jdoe");
        assert_eq!(import.dropped.len(), 1);
        assert!(!format!("{import:?}").contains("hunter2"));
    }

    #[test]
    fn paths_start_from_the_folder_of_the_file() {
        let (profile, _) = read("ca pki/ca.crt\ncert \"/etc/my certs/c.crt\"\nkey 'c.key'");
        let path = |file: Option<KeyFile>| file.unwrap().to_string();
        assert_eq!(path(profile.ca), "/home/jdoe/pki/ca.crt");
        assert_eq!(path(profile.certificate), "/etc/my certs/c.crt");
        assert_eq!(path(profile.key), "/home/jdoe/c.key");
        // From standard input there is no folder.
        let import = parse("ca ca.crt", "x", None);
        assert_eq!(import.findings[0].field, Some(Field::Ca));
    }

    #[test]
    fn mistakes_are_reported_by_line() {
        let text = "remote a b\nproto icmp\ncipher 'x\nca C:\\keys\\ca.crt\nport 0\n<key>\nSECRET";
        let (_, import) = read(text);
        let lines: Vec<_> = import.findings.iter().filter_map(|finding| finding.line).collect();
        assert_eq!(lines, [1, 2, 3, 4, 5, 6]);
        assert!(!format!("{import:?}").contains("SECRET"));
    }

    /// The plugin gives these values to OpenVPN as arguments, where a value with dashes in
    /// front would become an option.
    #[test]
    fn values_cannot_become_options() {
        for line in [
            "remote --up",
            "remote --script-security 3",
            "cipher --up",
            "auth --up",
            "data-ciphers AES-256-GCM:--up",
            "data-ciphers --up",
            "verify-x509-name --up name",
            "tls-remote --up",
            "tls-cipher --up",
            "http-proxy --up 80",
            "socks-proxy --up",
            "dev --up",
        ] {
            let (_, import) = read(line);
            let refused = import.findings.iter().any(|finding| finding.line == Some(1));
            assert!(refused || import.dropped.len() == 1, "{line}");
            let values = format!("{:?}", import.draft.config);
            assert!(!values.contains("--"), "{values}");
        }
    }

    #[test]
    fn authentication_types() {
        for (text, expected) in [
            ("client\ncert c\nkey k", Auth::Certificate),
            ("client\nauth-user-pass", Auth::Password),
            ("client\npkcs12 c.p12\nauth-user-pass", Auth::Both),
            ("secret s 1", Auth::StaticKey),
        ] {
            assert_eq!(read(text).0.auth, expected, "{text}");
        }
        let (profile, _) = read("secret s 1\ncipher AES-256-CBC");
        assert_eq!(profile.static_key.direction, Some(1));
        assert!(profile.data_ciphers.is_empty());
    }

    #[test]
    fn traffic() {
        let warned = |text: &str| {
            let (profile, import) = read(text);
            (profile.all_traffic, import.findings.len())
        };
        assert_eq!(warned("client"), (true, 1));
        assert_eq!(warned("redirect-gateway def1"), (true, 0));
        assert_eq!(warned("route 0.0.0.0 0.0.0.0"), (true, 0));
        assert_eq!(warned("pull-filter ignore redirect-gateway"), (false, 0));
    }

    #[test]
    fn optional_options() {
        let text = "setenv opt block-outside-dns\nsetenv opt something-new 1\nsetenv FOO bar\n\
                    setenv opt tls-version-min 1.2\nsetenv UV_ID 7";
        let lines: Vec<_> = dropped(text).into_iter().map(|(line, _)| line).collect();
        assert_eq!(lines, [1, 5]);
        assert_eq!(read(text).0.options["tls-version-min"], "1.2");
    }

    #[test]
    fn splitting_lines() {
        let split = |line| {
            words(line).map(|words| words.iter().map(|word| word.to_string()).collect::<Vec<_>>())
        };
        for (line, expected) in [
            ("a  b\tc", vec!["a", "b", "c"]),
            ("a \"b \\\" c\" 'd \\ e'", vec!["a", "b \" c", "d \\ e"]),
            ("a b#c ; d", vec!["a", "b#c"]),
            ("  # a", vec![]),
            ("a \"\" b\\ c", vec!["a", "", "b c"]),
            ("a c:\\\\x", vec!["a", "c:\\x"]),
        ] {
            assert_eq!(split(line).unwrap(), expected, "{line}");
        }
        for bad in ["a \"b", "a 'b", "a c:\\x", "a \\"] {
            assert!(split(bad).is_err(), "{bad}");
        }
    }

    proptest! {
        #[test]
        fn any_text_can_be_parsed(
            text in "((remote|proto|<ca>|</ca>|<connection>|</connection>|setenv opt|route|dev|secret|up|compress)( \\PC{0,12}){0,4}\n){0,20}"
        ) {
            parse(&text, "x", None);
        }
    }
}
