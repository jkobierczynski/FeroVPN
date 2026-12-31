//! OpenVPN profiles in the form of NetworkManager's plugin.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use ferovpn_core::openvpn::{
    Auth, CodePrompt, Compression, Keeper, KeyFile, OvpnProfile, Password, SharedKey, TlsKind,
    parse_ciphers, parse_gateways, parse_server_name,
};
use ferovpn_core::openvpn::{Gateway, ServerName};
use ferovpn_core::profile::Draft;

use crate::edit::Edit;
use crate::settings::{
    FLAG_AGENT_OWNED, FLAG_NOT_REQUIRED, FLAG_NOT_SAVED, Section, Settings, StringMap,
};
use crate::wireguard::{common_edits, value};

pub(crate) const SERVICE: &str = "org.freedesktop.NetworkManager.openvpn";

/// NetworkManager must not keep the answer to a challenge. Only plugins since 1.11 know
/// this setting.
pub(crate) const ANSWER_FLAGS: &str = "challenge-response-flags";

/// The plugin has no place for the question for a one-time code, and refuses to connect if
/// it finds a setting that it does not know. This is one that every version accepts and none
/// uses. (`name` is another, but NetworkManager loses it, and Netplan loses the `user`
/// section, which is meant for such things.)
const CODE: &str = "no-secret";
const CODE_PREFIX: &str = "ferovpn-static-challenge:";

/// Reads a profile, with its secrets if `settings` has them. `None` if it holds something
/// that this version cannot show, and so could not edit without harm.
pub(crate) fn from_settings(settings: &Settings, has_secrets: bool) -> Option<OvpnProfile> {
    let data = settings.string_map("vpn", "data");
    let secrets = settings.string_map("vpn", "secrets");
    let get = |key: &str| data.get(key).map(String::as_str).filter(|value| !value.is_empty());
    let text = |key: &str| get(key).unwrap_or_default().to_owned();
    let file = |key: &str| get(key).map(|path| KeyFile::Path(unescape(path)));
    let is_on = |key: &str| get(key) == Some("yes");

    let direction = |key: &str| match get(key) {
        None => Some(None),
        Some("0") => Some(Some(0)),
        Some("1") => Some(Some(1)),
        Some(_) => None,
    };
    let (tls_kind, tls_file) = match (file("ta"), file("tls-crypt"), file("tls-crypt-v2")) {
        (None, None, None) => (TlsKind::None, None),
        (Some(file), None, None) => (TlsKind::Auth, Some(file)),
        (None, Some(file), None) => (TlsKind::Crypt, Some(file)),
        (None, None, Some(file)) => (TlsKind::CryptV2, Some(file)),
        _ => return None,
    };
    let password = |key: &str| {
        let flags = data.get(&format!("{key}-flags")).map_or(Some(0), |f| f.parse::<u32>().ok())?;
        let secret = secrets.get(key).filter(|secret| !secret.is_empty());
        Some(if flags & FLAG_NOT_SAVED != 0 {
            Password::Ask
        } else if flags & FLAG_AGENT_OWNED != 0 {
            Password::Kept(Keeper::Keyring)
        } else if let Some(secret) = secret {
            Password::Stored(secret.clone().into())
        } else if flags & FLAG_NOT_REQUIRED != 0 {
            Password::Kept(Keeper::NotRequired)
        } else if has_secrets {
            Password::Kept(Keeper::FirstAnswer)
        } else {
            Password::Kept(Keeper::System)
        })
    };
    let number = |key: &str| match get(key) {
        None => Some(None),
        Some(number) => number.parse::<u32>().ok().map(Some),
    };
    let never_default = |section| {
        settings.get(section, "never-default").and_then(|v| v.downcast_ref().ok()).unwrap_or(false)
    };

    Some(OvpnProfile {
        gateways: get("remote").map_or(Ok(Vec::new()), parse_gateways).ok()?,
        port: number("port")?.map(u16::try_from).transpose().ok()?,
        tcp: is_on("proto-tcp"),
        auth: auth_from(get("connection-type")?)?,
        user: text("username"),
        password: password("password")?,
        code: get(CODE).and_then(code_from),
        ca: file("ca"),
        certificate: file("cert"),
        key: file("key"),
        key_password: password("cert-pass")?,
        static_key: SharedKey {
            file: file("static-key"),
            direction: direction("static-key-direction")?,
        },
        tls_kind,
        tls_key: SharedKey { file: tls_file, direction: direction("ta-dir")? },
        data_ciphers: parse_ciphers(&text("data-ciphers")).ok()?,
        cipher: text("cipher"),
        digest: text("auth"),
        compression: compression_from(get("compress"), get("comp-lzo"))?,
        mtu: number("tunnel-mtu")?,
        server_certificate: match get("remote-cert-tls") {
            None => false,
            Some("server") => true,
            Some(_) => return None,
        },
        server_name: match (get("verify-x509-name"), get("tls-remote")) {
            (None, None) => None,
            (Some(name), None) => Some(parse_server_name(name).ok()?),
            // An outdated setting, which cannot stand next to the new one.
            _ => return None,
        },
        all_traffic: !never_default("ipv4"),
        routes: Vec::new(),
        options: BTreeMap::new(),
        option_files: BTreeMap::new(),
    })
}

/// Everything in `vpn.data` that a profile sets. Files must have a path by now.
fn data(profile: &OvpnProfile) -> StringMap {
    let mut data = StringMap::new();
    let mut set = |key: &str, value: Option<String>| {
        data.extend(value.filter(|value| !value.is_empty()).map(|value| (key.to_owned(), value)));
    };
    let path = |file: &Option<KeyFile>| match file {
        Some(KeyFile::Path(path)) => Some(escape(path)),
        _ => None,
    };
    let yes = |on: bool| on.then(|| "yes".to_owned());
    let auth = profile.auth;

    set("connection-type", Some(auth_word(auth).to_owned()));
    let gateways: Vec<_> = profile.gateways.iter().map(Gateway::to_string).collect();
    set("remote", Some(gateways.join(", ")));
    set("port", profile.port.map(|port| port.to_string()));
    set("proto-tcp", yes(profile.tcp));
    // What another authentication type needs is kept, in case the user changes it back.
    set("username", Some(profile.user.clone()));
    set(CODE, profile.code.as_ref().map(code_text));
    set("ca", path(&profile.ca));
    set("cert", path(&profile.certificate));
    set("key", path(&profile.key));
    set("static-key", path(&profile.static_key.file));
    set("static-key-direction", profile.static_key.direction.map(|n| n.to_string()));
    let (key, direction) = match profile.tls_kind {
        TlsKind::None => ("", None),
        TlsKind::Auth => ("ta", profile.tls_key.direction),
        TlsKind::Crypt => ("tls-crypt", None),
        TlsKind::CryptV2 => ("tls-crypt-v2", None),
    };
    if !key.is_empty() {
        set(key, path(&profile.tls_key.file));
        set("ta-dir", direction.map(|direction| direction.to_string()));
    }
    set("data-ciphers", Some(profile.data_ciphers.join(":")));
    set("cipher", Some(profile.cipher.clone()));
    set("auth", Some(profile.digest.clone()));
    if let Some((key, value)) = compression_words(profile.compression) {
        set(key, Some(value.to_owned()));
    }
    set("tunnel-mtu", profile.mtu.map(|mtu| mtu.to_string()));
    set("remote-cert-tls", profile.server_certificate.then(|| "server".to_owned()));
    set("verify-x509-name", profile.server_name.as_ref().map(ServerName::to_string));
    if auth.has_password() {
        set("password-flags", Some(flags(&profile.password)));
    }
    if auth.has_certificate() {
        set("cert-pass-flags", Some(flags(&profile.key_password)));
    }

    for (key, option) in &profile.options {
        set(key, Some(option.clone()));
    }
    for (key, file) in &profile.option_files {
        let KeyFile::Path(path) = file else { continue };
        // The plugin reads this one as it is.
        let raw = *key == "crl-verify-file";
        set(key, Some(if raw { path.to_string_lossy().into_owned() } else { escape(path) }));
    }
    data
}

fn flags(password: &Password) -> String {
    let flags = match password {
        Password::Ask => FLAG_NOT_SAVED,
        Password::Stored(_) | Password::Kept(Keeper::System | Keeper::FirstAnswer) => 0,
        Password::Kept(Keeper::Keyring) => FLAG_AGENT_OWNED,
        Password::Kept(Keeper::NotRequired) => FLAG_NOT_REQUIRED,
    };
    flags.to_string()
}

/// A complete new profile.
pub(crate) fn new_settings(draft: &Draft, profile: &OvpnProfile, uuid: &str) -> Settings {
    let mut settings = Settings::default();
    let connection = settings.section_mut("connection");
    connection.insert("id".to_owned(), value(draft.name.as_str()));
    connection.insert("uuid".to_owned(), value(uuid));
    connection.insert("type".to_owned(), value("vpn"));
    connection.insert("autoconnect".to_owned(), value(draft.autoconnect));

    let mut data = data(profile);
    if profile.auth.has_password() {
        data.insert(ANSWER_FLAGS.to_owned(), FLAG_NOT_SAVED.to_string());
    }
    let mut secrets = StringMap::new();
    for (key, password) in passwords(profile) {
        if let Password::Stored(password) = password {
            secrets.insert(key.to_owned(), password.to_string());
        }
    }
    let vpn = settings.section_mut("vpn");
    vpn.insert("service-type".to_owned(), value(SERVICE));
    vpn.insert("data".to_owned(), data.into());
    if !secrets.is_empty() {
        vpn.insert("secrets".to_owned(), secrets.into());
    }

    for (name, is_v4) in [("ipv4", true), ("ipv6", false)] {
        let section = settings.section_mut(name);
        section.insert("method".to_owned(), value("auto"));
        if !profile.all_traffic {
            section.insert("never-default".to_owned(), value(true));
        }
        let routes = profile.routes.iter().filter(|net| net.addr().is_ipv4() == is_v4);
        let routes: Vec<_> = routes
            .map(|net| {
                Section::from([
                    ("dest".to_owned(), value(net.network().to_string())),
                    ("prefix".to_owned(), value(u32::from(net.prefix_len()))),
                ])
            })
            .collect();
        if !routes.is_empty() {
            section.insert("route-data".to_owned(), value(routes));
        }
    }
    settings
}

/// The passwords that the authentication type uses.
fn passwords(profile: &OvpnProfile) -> Vec<(&'static str, &Password)> {
    let mut passwords = Vec::new();
    if profile.auth.has_password() {
        passwords.push(("password", &profile.password));
    }
    if profile.auth.has_certificate() {
        passwords.push(("cert-pass", &profile.key_password));
    }
    passwords
}

/// What has to change to turn `old` into `new`, and nothing more.
pub(crate) fn edits(
    (old_draft, old): (&Draft, &OvpnProfile),
    (new_draft, new): (&Draft, &OvpnProfile),
) -> Vec<Edit> {
    let mut edits = common_edits(old_draft, new_draft);
    let (old_data, new_data) = (data(old), data(new));
    for key in old_data.keys().filter(|key| !new_data.contains_key(*key)) {
        edits.push(Edit::UnsetVpnData { key: key.clone() });
    }
    for (key, value) in &new_data {
        if old_data.get(key) != Some(value) {
            edits.push(Edit::SetVpnData { key: key.clone(), value: value.clone() });
        }
    }

    let old_passwords = BTreeMap::from_iter(passwords(old));
    let new_passwords = BTreeMap::from_iter(passwords(new));
    for (key, password) in &new_passwords {
        if old_passwords.get(key) == Some(password) {
            continue;
        }
        edits.push(match password {
            Password::Stored(password) => {
                Edit::SetVpnSecret { key: (*key).to_owned(), value: password.to_string() }
            }
            _ => Edit::UnsetVpnSecret { key: (*key).to_owned() },
        });
    }
    for key in old_passwords.keys().filter(|key| !new_passwords.contains_key(*key)) {
        edits.push(Edit::UnsetVpnSecret { key: (*key).to_owned() });
    }

    if old.all_traffic != new.all_traffic {
        for section in ["ipv4", "ipv6"] {
            let (section, key) = (section.to_owned(), "never-default".to_owned());
            edits.push(if new.all_traffic {
                Edit::Unset { section, key }
            } else {
                Edit::Set { section, key, value: value(true) }
            });
        }
    }
    edits
}

fn auth_word(auth: Auth) -> &'static str {
    match auth {
        Auth::Certificate => "tls",
        Auth::Password => "password",
        Auth::Both => "password-tls",
        Auth::StaticKey => "static-key",
    }
}

fn auth_from(word: &str) -> Option<Auth> {
    Auth::ALL.into_iter().find(|auth| auth_word(*auth) == word)
}

fn compression_words(compression: Compression) -> Option<(&'static str, &'static str)> {
    Some(match compression {
        Compression::Unset => return None,
        Compression::Server => ("compress", "yes"),
        Compression::Lzo => ("compress", "lzo"),
        Compression::Lz4 => ("compress", "lz4"),
        Compression::Lz4V2 => ("compress", "lz4-v2"),
        Compression::OldLzo => ("comp-lzo", "yes"),
        Compression::OldLzoAdaptive => ("comp-lzo", "adaptive"),
        // Older KDE versions wrote `no` for a setting that was not there.
        Compression::OldLzoNo => ("comp-lzo", "no-by-default"),
    })
}

fn compression_from(compress: Option<&str>, comp_lzo: Option<&str>) -> Option<Compression> {
    let words = match (compress, comp_lzo) {
        (None, None | Some("no")) => return Some(Compression::Unset),
        (Some(word), None) => ("compress", word),
        (None, Some(word)) => ("comp-lzo", word),
        _ => return None,
    };
    Compression::ALL.into_iter().find(|compression| compression_words(*compression) == Some(words))
}

/// The question for a one-time code, from the setting that FeroVPN keeps it in.
pub(crate) fn code(settings: &StringMap) -> Option<CodePrompt> {
    settings.get(CODE).and_then(|text| code_from(text))
}

fn code_from(text: &str) -> Option<CodePrompt> {
    let (flags, text) = text.strip_prefix(CODE_PREFIX)?.split_once(':')?;
    Some(CodePrompt {
        text: text.to_owned(),
        echo: flags.contains('e'),
        joined: flags.contains('j'),
    })
}

fn code_text(code: &CodePrompt) -> String {
    let echo = if code.echo { "e" } else { "" };
    let joined = if code.joined { "j" } else { "" };
    format!("{CODE_PREFIX}{echo}{joined}:{}", code.text)
}

/// The plugin undoes this. It is for paths that are not UTF-8.
fn escape(path: &Path) -> String {
    let mut text = String::new();
    for chunk in path.as_os_str().as_bytes().utf8_chunks() {
        text.push_str(&chunk.valid().replace('\\', "\\\\"));
        for byte in chunk.invalid() {
            text.push_str(&format!("\\{byte:03o}"));
        }
    }
    text
}

pub(crate) fn unescape(text: &str) -> PathBuf {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((first, after)) = rest.split_first() {
        rest = after;
        if *first != b'\\' {
            bytes.push(*first);
            continue;
        }
        let digits = rest.iter().take(3).take_while(|b| (b'0'..=b'7').contains(b)).count();
        if digits > 0 {
            let octal = rest[..digits].iter().fold(0u32, |n, b| n * 8 + u32::from(b - b'0'));
            bytes.push(octal as u8);
            rest = &rest[digits..];
            continue;
        }
        let Some((next, after)) = rest.split_first() else { break };
        rest = after;
        bytes.push(match next {
            b'b' => 8,
            b'f' => 12,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 11,
            other => *other,
        });
    }
    OsString::from_vec(bytes).into()
}

#[cfg(test)]
mod tests {
    use ferovpn_core::openvpn::protocol;
    use ferovpn_core::profile::Config;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;

    fn draft(profile: &OvpnProfile) -> Draft {
        Draft {
            name: "x".into(),
            autoconnect: false,
            config: Config::OpenVpn(profile.clone().into()),
        }
    }

    fn file() -> impl Strategy<Value = Option<KeyFile>> {
        let path = prop::collection::vec(prop_oneof![Just(b'\\'), Just(b'n'), 1..=255u8], 1..6);
        prop::option::of(path.prop_map(|bytes| {
            let mut path = b"/".to_vec();
            path.extend(bytes);
            KeyFile::Path(OsString::from_vec(path).into())
        }))
    }

    fn password() -> impl Strategy<Value = Password> {
        prop_oneof![
            Just(Password::Ask),
            "[a-z]{1,5}".prop_map(|text| Password::Stored(text.into())),
        ]
    }

    fn profile() -> impl Strategy<Value = OvpnProfile> {
        let gateway = (
            select(vec!["vpn.example.com", "192.0.2.1", "2001:db8::1"]),
            prop::option::of(1..3u16),
            prop::option::of(select(vec!["udp", "tcp", "udp6"])),
        );
        let gateway = gateway.prop_map(|(host, port, proto)| Gateway {
            host: host.into(),
            port,
            protocol: proto.and_then(protocol),
        });
        let direction = || prop::option::of(0..2u8);
        let shared = move || {
            (file(), direction()).prop_map(|(file, direction)| SharedKey { file, direction })
        };
        let code = ("[a-z:]{0,5}", any::<bool>(), any::<bool>())
            .prop_map(|(text, echo, joined)| CodePrompt { text, echo, joined });
        let login = (select(&Auth::ALL[..]), "[a-z]{0,3}", password(), prop::option::of(code));
        let files = (file(), file(), file(), password());
        let keys = (shared(), select(&TlsKind::ALL[..]), shared());
        let ciphers = (
            prop::collection::vec("[A-Z]{1,3}", 0..3),
            "[A-Z]{0,3}",
            "[A-Z]{0,3}",
            select(&Compression::ALL[..]),
        );
        let rest = (
            prop::option::of(1300..1302u32),
            any::<bool>(),
            prop::option::of("[a-z:]{1,4}"),
            any::<bool>(),
        );
        let network =
            (prop::collection::vec(gateway, 0..3), prop::option::of(1..3u16), any::<bool>());
        (network, login, files, keys, ciphers, rest).prop_map(
            |(
                (gateways, port, tcp),
                (auth, user, password, code),
                (ca, certificate, key, key_password),
                (static_key, tls_kind, mut tls_key),
                (data_ciphers, cipher, digest, compression),
                (mtu, server_certificate, server_name, all_traffic),
            )| {
                // What means nothing is not stored.
                if tls_kind == TlsKind::None || tls_key.file.is_none() {
                    tls_key = SharedKey::default();
                }
                if tls_kind != TlsKind::Auth {
                    tls_key.direction = None;
                }
                let tls_kind = if tls_key.file.is_none() { TlsKind::None } else { tls_kind };
                OvpnProfile {
                    gateways,
                    port,
                    tcp,
                    auth,
                    user,
                    password: if auth.has_password() { password } else { Password::Ask },
                    code,
                    ca,
                    certificate,
                    key,
                    key_password: if auth.has_certificate() { key_password } else { Password::Ask },
                    static_key,
                    tls_kind,
                    tls_key,
                    data_ciphers,
                    cipher,
                    digest,
                    compression,
                    mtu,
                    server_certificate,
                    server_name: server_name.map(|name| parse_server_name(&name).unwrap()),
                    all_traffic,
                    ..OvpnProfile::default()
                }
            },
        )
    }

    /// A password that the authentication type does not use has no flags.
    fn read(settings: &Settings) -> OvpnProfile {
        let mut profile = from_settings(settings, true).unwrap();
        if !profile.auth.has_password() {
            profile.password = Password::Ask;
        }
        if !profile.auth.has_certificate() {
            profile.key_password = Password::Ask;
        }
        profile
    }

    proptest! {
        #[test]
        fn edits_turn_one_profile_into_another(first in profile(), second in profile()) {
            let mut settings = new_settings(&draft(&first), &first, "id");
            // Something from another version, which must survive.
            Edit::SetVpnData { key: "future".into(), value: "x".into() }
                .apply(&mut settings)
                .unwrap();
            prop_assert_eq!(&read(&settings), &first);
            let unchanged = edits((&draft(&first), &first), (&draft(&first), &first));
            prop_assert!(unchanged.is_empty());

            for edit in edits((&draft(&first), &first), (&draft(&second), &second)) {
                edit.apply(&mut settings).unwrap();
            }
            prop_assert_eq!(&read(&settings), &second);
            prop_assert_eq!(&settings.string_map("vpn", "data")["future"], "x");
        }

        #[test]
        fn any_path_survives(bytes in prop::collection::vec(1..=255u8, 0..12)) {
            let path = PathBuf::from(OsString::from_vec(bytes));
            prop_assert_eq!(unescape(&escape(&path)), path);
        }
    }

    #[test]
    fn profiles_with_settings_that_cannot_be_shown_are_not_edited() {
        let first = OvpnProfile::default();
        for (key, value) in [
            ("connection-type", "future"),
            ("remote", "a b:c"),
            ("tls-crypt", "/and/ta"),
            ("comp-lzo", "future"),
            ("remote-cert-tls", "client"),
            ("tls-remote", "x"),
            ("port", "x"),
            ("password-flags", "x"),
        ] {
            let mut settings = new_settings(&draft(&first), &first, "id");
            for (key, value) in [("ta", "/ta"), ("verify-x509-name", "name:x"), (key, value)] {
                Edit::SetVpnData { key: key.into(), value: value.into() }
                    .apply(&mut settings)
                    .unwrap();
            }
            assert_eq!(from_settings(&settings, true), None, "{key}");
        }
    }
}
