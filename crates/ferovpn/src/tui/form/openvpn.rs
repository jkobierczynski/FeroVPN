//! The fields of an OpenVPN profile.

use ferovpn_core::check::{Field, Finding};
use ferovpn_core::openvpn::{
    Auth, CodePrompt, Compression, KeyFile, OvpnProfile, Password, TlsKind, parse_algorithm,
    parse_ciphers, parse_gateways, parse_key_file, parse_server_name,
};
use ferovpn_core::review::{self, join};
use ferovpn_core::t;
use ferovpn_core::wireguard::{parse_mtu, parse_port};
use zeroize::Zeroizing;

use super::super::input::Input;
use super::{Choice, Kept, Row, number, parse};

const TEXTS: [Field; 15] = [
    Field::Gateways,
    Field::Port,
    Field::User,
    Field::Password,
    Field::Ca,
    Field::Certificate,
    Field::Key,
    Field::KeyPassword,
    Field::StaticKey,
    Field::TlsKey,
    Field::DataCiphers,
    Field::Cipher,
    Field::Digest,
    Field::Mtu,
    Field::ServerName,
];

#[derive(Clone)]
pub struct OvpnForm {
    /// The choices, and everything that is not shown as text: passwords, keys from an
    /// imported file and settings without a field.
    profile: OvpnProfile,
    inputs: Vec<(Field, Input)>,
    /// What the server's administrator wrote, in case the user turns it off and on.
    code: CodePrompt,
}

pub fn new_profile() -> OvpnProfile {
    OvpnProfile { auth: Auth::Both, ..OvpnProfile::default() }
}

pub fn uses_advanced(profile: &OvpnProfile) -> bool {
    let usual = OvpnProfile::default();
    profile.tls_kind != usual.tls_kind
        || profile.data_ciphers != usual.data_ciphers
        || profile.cipher != usual.cipher
        || profile.digest != usual.digest
        || profile.compression != usual.compression
        || profile.mtu != usual.mtu
        || profile.server_certificate != usual.server_certificate
        || profile.server_name != usual.server_name
}

impl OvpnForm {
    pub fn new(mut profile: OvpnProfile) -> Self {
        let mut inputs = Vec::new();
        for field in TEXTS {
            let input = match field {
                Field::Gateways => Input::new(&join(&profile.gateways)),
                Field::Port => number(profile.port.map(u32::from)),
                Field::User => Input::new(&profile.user),
                Field::DataCiphers => Input::new(&profile.data_ciphers.join(", ")),
                Field::Cipher => Input::new(&profile.cipher),
                Field::Digest => Input::new(&profile.digest),
                Field::Mtu => number(profile.mtu),
                Field::ServerName => {
                    let name = profile.server_name.as_ref().map(ToString::to_string);
                    Input::new(&name.unwrap_or_default())
                }
                _ => match file_mut(&mut profile, field) {
                    Some(file) => take_path(file),
                    None => Input::default(),
                },
            };
            inputs.push((field, input));
        }
        let code = profile.code.clone().unwrap_or_default();
        Self { profile, inputs, code }
    }

    pub fn rows(&self, advanced: bool) -> Vec<Row> {
        use Row::{Choice, Text};
        let auth = self.profile.auth;
        let mut rows = vec![Text(Field::Gateways), Text(Field::Port), Choice(Field::Protocol)];
        rows.push(Choice(Field::Authentication));
        if auth.has_password() {
            rows.extend([Text(Field::User), Text(Field::Password), Choice(Field::OneTimeCode)]);
        }
        if auth != Auth::StaticKey {
            rows.push(Text(Field::Ca));
        }
        if auth.has_certificate() {
            rows.extend([Field::Certificate, Field::Key, Field::KeyPassword].map(Text));
        }
        if auth == Auth::StaticKey {
            rows.extend([Text(Field::StaticKey), Choice(Field::KeyDirection)]);
        }
        rows.extend([Choice(Field::AllTraffic), Row::Autoconnect]);
        if !advanced {
            return rows;
        }
        if auth != Auth::StaticKey {
            rows.push(Choice(Field::TlsKind));
            if self.profile.tls_kind != TlsKind::None {
                rows.push(Text(Field::TlsKey));
            }
            if self.profile.tls_kind == TlsKind::Auth {
                rows.push(Choice(Field::KeyDirection));
            }
            rows.extend([Choice(Field::ServerCertificate), Text(Field::ServerName)]);
            rows.push(Text(Field::DataCiphers));
        }
        rows.extend([Text(Field::Cipher), Text(Field::Digest)]);
        rows.extend([Choice(Field::Compression), Text(Field::Mtu)]);
        rows
    }

    pub fn input(&self, field: Field) -> Option<&Input> {
        self.inputs.iter().find(|(other, _)| *other == field).map(|(_, input)| input)
    }

    pub fn input_mut(&mut self, field: Field) -> Option<&mut Input> {
        self.inputs.iter_mut().find(|(other, _)| *other == field).map(|(_, input)| input)
    }

    pub fn choice(&self, field: Field) -> Option<Choice> {
        let profile = &self.profile;
        let word = match field {
            Field::OneTimeCode => return Some(Choice::On(profile.code.is_some())),
            Field::ServerCertificate => return Some(Choice::On(profile.server_certificate)),
            Field::AllTraffic => return Some(Choice::On(profile.all_traffic)),
            Field::Protocol => if profile.tcp { "TCP" } else { "UDP" }.to_owned(),
            Field::Authentication => profile.auth.to_string(),
            Field::TlsKind => profile.tls_kind.to_string(),
            Field::Compression => profile.compression.to_string(),
            Field::KeyDirection => {
                self.direction().map_or_else(|| t!("none"), |direction| direction.to_string())
            }
            _ => return None,
        };
        Some(Choice::Word(word))
    }

    fn direction(&self) -> Option<u8> {
        match self.profile.auth {
            Auth::StaticKey => self.profile.static_key.direction,
            _ => self.profile.tls_key.direction,
        }
    }

    pub fn next(&mut self, field: Field) {
        fn after<T: PartialEq + Copy>(all: &[T], now: T) -> T {
            let position = all.iter().position(|value| *value == now).unwrap_or(0);
            all[(position + 1) % all.len()]
        }
        let direction = after(&[None, Some(0), Some(1)], self.direction());
        let profile = &mut self.profile;
        match field {
            Field::OneTimeCode => {
                profile.code = profile.code.is_none().then(|| self.code.clone());
            }
            Field::ServerCertificate => profile.server_certificate = !profile.server_certificate,
            Field::AllTraffic => profile.all_traffic = !profile.all_traffic,
            Field::Protocol => profile.tcp = !profile.tcp,
            Field::Authentication => profile.auth = after(&Auth::ALL, profile.auth),
            Field::TlsKind => profile.tls_kind = after(&TlsKind::ALL, profile.tls_kind),
            Field::Compression => {
                profile.compression = after(&Compression::ALL, profile.compression);
            }
            Field::KeyDirection => match profile.auth {
                Auth::StaticKey => profile.static_key.direction = direction,
                _ => profile.tls_key.direction = direction,
            },
            _ => {}
        }
    }

    pub fn kept(&self, field: Field) -> Option<Kept> {
        let password = |password: &Password| Kept {
            text: match password {
                Password::Ask if field == Field::KeyPassword => t!("key-password-hint-ask"),
                Password::Ask => t!("password-hint-ask"),
                other => t!("password-hint-kept", state = review::password(field, other)),
            },
            masked: true,
        };
        match field {
            Field::Password => Some(password(&self.profile.password)),
            Field::KeyPassword => Some(password(&self.profile.key_password)),
            _ => file(&self.profile, field)
                .map(|file| Kept { text: t!("file-kept", file = file), masked: false }),
        }
    }

    pub fn forget(&mut self, field: Field) {
        match field {
            Field::Password => self.profile.password = Password::Ask,
            Field::KeyPassword => self.profile.key_password = Password::Ask,
            _ => {
                if let Some(file) = file_mut(&mut self.profile, field) {
                    *file = None;
                }
            }
        }
    }

    pub fn read(&self, findings: &mut Vec<Finding>) -> OvpnProfile {
        let mut profile = self.profile.clone();
        for (field, input) in &self.inputs {
            let field = *field;
            match field {
                Field::Gateways => {
                    let gateways = parse(findings, field, input, parse_gateways);
                    profile.gateways = gateways.unwrap_or_default();
                }
                Field::Port => profile.port = parse(findings, field, input, parse_port),
                Field::User => profile.user = input.text().to_owned(),
                Field::Password if !input.exact().is_empty() => {
                    profile.password = stored(input);
                }
                Field::KeyPassword if !input.exact().is_empty() => {
                    profile.key_password = stored(input);
                }
                Field::DataCiphers => {
                    let ciphers = parse(findings, field, input, parse_ciphers);
                    profile.data_ciphers = ciphers.unwrap_or_default();
                }
                Field::Cipher => {
                    let cipher = parse(findings, field, input, parse_algorithm);
                    profile.cipher = cipher.unwrap_or_default();
                }
                Field::Digest => {
                    let digest = parse(findings, field, input, parse_algorithm);
                    profile.digest = digest.unwrap_or_default();
                }
                Field::Mtu => profile.mtu = parse(findings, field, input, parse_mtu),
                Field::ServerName => {
                    profile.server_name = parse(findings, field, input, parse_server_name);
                }
                _ => {
                    if let Some(file) = file_mut(&mut profile, field)
                        && !input.is_empty()
                    {
                        *file = parse(findings, field, input, parse_key_file);
                    }
                }
            }
        }
        profile
    }
}

fn stored(input: &Input) -> Password {
    Password::Stored(Zeroizing::new(input.exact().to_owned()))
}

fn file(profile: &OvpnProfile, field: Field) -> Option<&KeyFile> {
    match field {
        Field::Ca => profile.ca.as_ref(),
        Field::Certificate => profile.certificate.as_ref(),
        Field::Key => profile.key.as_ref(),
        Field::StaticKey => profile.static_key.file.as_ref(),
        Field::TlsKey => profile.tls_key.file.as_ref(),
        _ => None,
    }
}

fn file_mut(profile: &mut OvpnProfile, field: Field) -> Option<&mut Option<KeyFile>> {
    match field {
        Field::Ca => Some(&mut profile.ca),
        Field::Certificate => Some(&mut profile.certificate),
        Field::Key => Some(&mut profile.key),
        Field::StaticKey => Some(&mut profile.static_key.file),
        Field::TlsKey => Some(&mut profile.tls_key.file),
        _ => None,
    }
}

/// Moves a path into a field, unless it would not survive that. Such a path stays, and can
/// only be replaced.
fn take_path(file: &mut Option<KeyFile>) -> Input {
    if let Some(KeyFile::Path(path)) = file
        && let Some(text) = path.to_str()
    {
        let input = Input::new(text);
        if input.text() == text {
            *file = None;
            return input;
        }
    }
    Input::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_untouched_form_changes_nothing() {
        let inline = KeyFile::Inline { name: "ca.crt", content: b"x".to_vec().into() };
        let profile = OvpnProfile {
            gateways: parse_gateways("a:1, [::1]::tcp").unwrap(),
            port: Some(443),
            user: "jdoe".into(),
            password: Password::Stored(" with spaces ".to_owned().into()),
            code: Some(CodePrompt { text: "Token".into(), echo: true, joined: false }),
            ca: Some(inline),
            certificate: Some(KeyFile::Path("/etc/a file.crt".into())),
            key: Some(KeyFile::Path("/odd/name ".into())),
            tls_kind: TlsKind::Auth,
            data_ciphers: vec!["AES-256-GCM".into(), "?X".into()],
            mtu: Some(1400),
            server_name: Some(parse_server_name("subject:C=NL, CN=a").unwrap()),
            routes: vec!["10.0.0.0/8".parse().unwrap()],
            options: [("float", "yes".to_owned())].into(),
            ..OvpnProfile::default()
        };
        let mut findings = Vec::new();
        assert_eq!(OvpnForm::new(profile.clone()).read(&mut findings), profile);
        assert_eq!(findings, []);
    }

    #[test]
    fn every_row_has_something_to_show() {
        for auth in Auth::ALL {
            for tls_kind in TlsKind::ALL {
                let form = OvpnForm::new(OvpnProfile { auth, tls_kind, ..new_profile() });
                for row in form.rows(true) {
                    assert!(match row {
                        Row::Text(field) => form.input(field).is_some(),
                        Row::Choice(field) => form.choice(field).is_some(),
                        _ => true,
                    });
                }
            }
        }
    }

    #[test]
    fn choices_go_round() {
        let mut form = OvpnForm::new(OvpnProfile {
            code: Some(CodePrompt { text: "Token".into(), echo: true, joined: true }),
            ..new_profile()
        });
        let before = form.profile.clone();
        for (field, count) in [
            (Field::Protocol, 2),
            (Field::OneTimeCode, 2),
            (Field::Authentication, 4),
            (Field::TlsKind, 4),
            (Field::Compression, 8),
            (Field::KeyDirection, 3),
        ] {
            for _ in 1..count {
                form.next(field);
                assert_ne!(form.profile, before, "{field}");
            }
            form.next(field);
            assert_eq!(form.profile, before, "{field}");
        }
    }
}
