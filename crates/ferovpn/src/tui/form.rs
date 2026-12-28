//! The editor's form: every field as text, until the user saves.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ferovpn_core::check::{
    Field, Finding, Level, PeerField, Surroundings, check, free_interface, has_errors,
};
use ferovpn_core::key::{PublicKey, SecretKey};
use ferovpn_core::profile::{Draft, ProfileEntry};
use ferovpn_core::review::join;
use ferovpn_core::wireguard::{
    Secret, WgPeer, WgProfile, items, parse_dns, parse_firewall_mark, parse_keepalive, parse_mtu,
    parse_net, parse_port, parse_public_key, parse_secret_key,
};

use super::input::Input;

/// A line of the form that can have the focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    Text(Field),
    Autoconnect,
    Routes,
}

#[derive(Clone, Default)]
pub struct SecretInput {
    /// Used as long as nothing is typed.
    pub stored: Secret,
    pub input: Input,
}

#[derive(Clone, Default)]
struct PeerForm {
    stored_as: Option<PublicKey>,
    public_key: Input,
    endpoint: Input,
    allowed_ips: Input,
    preshared_key: SecretInput,
    keepalive: Input,
}

#[derive(Clone)]
pub struct Form {
    /// The profile being edited. `None` for a new one.
    pub original: Option<ProfileEntry>,
    name: Input,
    interface: Input,
    private_key: SecretInput,
    addresses: Input,
    dns: Input,
    listen_port: Input,
    mtu: Input,
    firewall_mark: Input,
    pub autoconnect: bool,
    pub routes: bool,
    peers: Vec<PeerForm>,

    pub focus: Row,
    pub advanced: bool,
    /// After the first attempt to save, empty fields count as mistakes too.
    pub attempted: bool,
    pub changed: bool,
}

/// What the form says, as far as it can be read.
pub struct Reading {
    pub draft: Draft,
    pub findings: Vec<Finding>,
}

impl Form {
    /// A new profile with a new key and one empty peer.
    pub fn new(entries: &[ProfileEntry]) -> Self {
        let wireguard = WgProfile {
            interface: free_interface("wg0", entries),
            private_key: Secret::Known(SecretKey::generate_private()),
            peers: vec![WgPeer::default()],
            ..WgProfile::default()
        };
        Self::from_draft(Draft { name: String::new(), autoconnect: false, wireguard })
    }

    pub fn edit(entry: ProfileEntry) -> Option<Self> {
        let form = Self::from_draft(entry.draft()?);
        Some(Self { original: Some(entry), ..form })
    }

    pub fn from_draft(draft: Draft) -> Self {
        let Draft { name, autoconnect, wireguard: profile } = draft;
        let number = |n: Option<u32>| Input::new(&n.map(|n| n.to_string()).unwrap_or_default());
        let dns = profile.dns.iter().map(ToString::to_string);
        let dns: Vec<_> = dns.chain(profile.dns_search.iter().cloned()).collect();
        let peers = profile.peers.into_iter().map(|peer| PeerForm {
            stored_as: peer.stored_as,
            public_key: Input::new(&peer.public_key.map(|k| k.to_string()).unwrap_or_default()),
            endpoint: Input::new(&peer.endpoint.map(|e| e.to_string()).unwrap_or_default()),
            allowed_ips: Input::new(&join(&peer.allowed_ips)),
            preshared_key: SecretInput { stored: peer.preshared_key, input: Input::default() },
            keepalive: number((peer.keepalive != 0).then_some(peer.keepalive.into())),
        });
        let advanced = profile.listen_port.is_some()
            || profile.mtu.is_some()
            || profile.firewall_mark.is_some()
            || !profile.routes;
        Self {
            original: None,
            name: Input::new(&name),
            interface: Input::new(&profile.interface),
            private_key: SecretInput { stored: profile.private_key, input: Input::default() },
            addresses: Input::new(&join(&profile.addresses)),
            dns: Input::new(&dns.join(", ")),
            listen_port: number(profile.listen_port.map(u32::from)),
            mtu: number(profile.mtu),
            firewall_mark: number(profile.firewall_mark),
            autoconnect,
            routes: profile.routes,
            peers: peers.collect(),
            focus: Row::Text(Field::Name),
            advanced,
            attempted: false,
            changed: false,
        }
    }

    /// The lines that are shown, in order.
    pub fn rows(&self) -> Vec<Row> {
        let mut rows =
            vec![Row::Text(Field::Name), Row::Text(Field::PrivateKey), Row::Text(Field::Addresses)];
        rows.extend([Row::Text(Field::Dns), Row::Autoconnect]);
        if self.advanced {
            let fields = [Field::Interface, Field::ListenPort, Field::Mtu, Field::FirewallMark];
            rows.extend(fields.map(Row::Text));
            rows.push(Row::Routes);
        }
        for index in 0..self.peers.len() {
            let fields = [
                PeerField::PublicKey,
                PeerField::Endpoint,
                PeerField::AllowedIps,
                PeerField::Keepalive,
                PeerField::PresharedKey,
            ];
            rows.extend(fields.map(|field| Row::Text(Field::Peer(index, field))));
        }
        rows
    }

    pub fn input(&self, field: Field) -> &Input {
        match field {
            Field::Name => &self.name,
            Field::Interface => &self.interface,
            Field::PrivateKey => &self.private_key.input,
            Field::Addresses => &self.addresses,
            Field::Dns => &self.dns,
            Field::ListenPort => &self.listen_port,
            Field::Mtu => &self.mtu,
            Field::FirewallMark => &self.firewall_mark,
            Field::Peer(index, field) => {
                let peer = &self.peers[index];
                match field {
                    PeerField::PublicKey => &peer.public_key,
                    PeerField::AllowedIps => &peer.allowed_ips,
                    PeerField::Endpoint => &peer.endpoint,
                    PeerField::PresharedKey => &peer.preshared_key.input,
                    PeerField::Keepalive => &peer.keepalive,
                }
            }
        }
    }

    fn input_mut(&mut self, field: Field) -> &mut Input {
        match field {
            Field::Name => &mut self.name,
            Field::Interface => &mut self.interface,
            Field::PrivateKey => &mut self.private_key.input,
            Field::Addresses => &mut self.addresses,
            Field::Dns => &mut self.dns,
            Field::ListenPort => &mut self.listen_port,
            Field::Mtu => &mut self.mtu,
            Field::FirewallMark => &mut self.firewall_mark,
            Field::Peer(index, field) => {
                let peer = &mut self.peers[index];
                match field {
                    PeerField::PublicKey => &mut peer.public_key,
                    PeerField::AllowedIps => &mut peer.allowed_ips,
                    PeerField::Endpoint => &mut peer.endpoint,
                    PeerField::PresharedKey => &mut peer.preshared_key.input,
                    PeerField::Keepalive => &mut peer.keepalive,
                }
            }
        }
    }

    pub fn secret(&self, field: Field) -> Option<&SecretInput> {
        match field {
            Field::PrivateKey => Some(&self.private_key),
            Field::Peer(index, PeerField::PresharedKey) => Some(&self.peers[index].preshared_key),
            _ => None,
        }
    }

    fn secret_mut(&mut self, field: Field) -> Option<&mut SecretInput> {
        match field {
            Field::PrivateKey => Some(&mut self.private_key),
            Field::Peer(index, PeerField::PresharedKey) => {
                Some(&mut self.peers[index].preshared_key)
            }
            _ => None,
        }
    }

    /// The public key that belongs to the private key in the form.
    pub fn own_public_key(&self) -> Option<PublicKey> {
        if self.private_key.input.is_empty() {
            self.private_key.stored.known().map(SecretKey::public)
        } else {
            self.private_key.input.text().parse::<SecretKey>().ok().map(|key| key.public())
        }
    }

    pub fn key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('n') => self.add_peer(),
                KeyCode::Char('x') => self.remove_peer(),
                KeyCode::Char('g') => self.generate(),
                KeyCode::Char('t') => self.set_advanced(!self.advanced),
                _ => self.type_key(key),
            }
            return;
        }
        match key.code {
            KeyCode::Up | KeyCode::BackTab => self.step(-1),
            KeyCode::Down | KeyCode::Tab | KeyCode::Enter => self.step(1),
            KeyCode::PageUp => self.step(-5),
            KeyCode::PageDown => self.step(5),
            _ => self.type_key(key),
        }
    }

    pub fn paste(&mut self, text: &str) {
        if let Row::Text(field) = self.focus {
            self.input_mut(field).insert(text);
            self.changed = true;
        }
    }

    fn type_key(&mut self, key: KeyEvent) {
        let is_space = key.code == KeyCode::Char(' ');
        match self.focus {
            Row::Autoconnect if is_space => self.autoconnect = !self.autoconnect,
            Row::Routes if is_space => self.routes = !self.routes,
            Row::Autoconnect | Row::Routes => return,
            Row::Text(field) => {
                let removes = matches!(key.code, KeyCode::Backspace | KeyCode::Delete);
                match self.secret_mut(field) {
                    Some(secret) if removes && secret.input.is_empty() => {
                        secret.stored = Secret::None;
                    }
                    _ => {
                        if !self.input_mut(field).key(key) {
                            return;
                        }
                    }
                }
            }
        }
        let moves =
            matches!(key.code, KeyCode::Left | KeyCode::Right | KeyCode::Home | KeyCode::End);
        self.changed |= !moves;
    }

    fn step(&mut self, by: isize) {
        let rows = self.rows();
        let now = rows.iter().position(|row| *row == self.focus).unwrap_or(0);
        self.focus = rows[now.saturating_add_signed(by).min(rows.len() - 1)];
    }

    fn set_advanced(&mut self, advanced: bool) {
        self.advanced = advanced;
        if !self.rows().contains(&self.focus) {
            self.focus = Row::Autoconnect;
        }
    }

    fn add_peer(&mut self) {
        self.peers.push(PeerForm::default());
        self.focus = Row::Text(Field::Peer(self.peers.len() - 1, PeerField::PublicKey));
        self.changed = true;
    }

    fn remove_peer(&mut self) {
        let Row::Text(Field::Peer(index, _)) = self.focus else { return };
        self.peers.remove(index);
        self.focus = match index.checked_sub(1).or((!self.peers.is_empty()).then_some(0)) {
            Some(index) => Row::Text(Field::Peer(index, PeerField::PublicKey)),
            None => Row::Autoconnect,
        };
        self.changed = true;
    }

    fn generate(&mut self) {
        let Row::Text(field) = self.focus else { return };
        let Some(secret) = self.secret_mut(field) else { return };
        let key = match field {
            Field::PrivateKey => SecretKey::generate_private(),
            _ => SecretKey::generate_preshared(),
        };
        secret.stored = Secret::Known(key);
        secret.input.clear();
        self.changed = true;
    }

    /// Reads the fields and checks the result.
    pub fn read(&self, around: Surroundings<'_>) -> Reading {
        let mut reader = Reader { form: self, errors: Vec::new() };
        let (dns, dns_search) = reader.field(Field::Dns, parse_dns).unwrap_or_default();
        let wireguard = WgProfile {
            interface: self.interface.text().to_owned(),
            private_key: reader.secret(Field::PrivateKey, &self.private_key),
            addresses: reader.nets(Field::Addresses),
            dns,
            dns_search,
            listen_port: reader.field(Field::ListenPort, parse_port),
            mtu: reader.field(Field::Mtu, parse_mtu),
            firewall_mark: reader.field(Field::FirewallMark, parse_firewall_mark).flatten(),
            routes: self.routes,
            peers: (0..self.peers.len()).map(|index| reader.peer(index)).collect(),
        };
        let draft =
            Draft { name: self.name.text().to_owned(), autoconnect: self.autoconnect, wireguard };
        let mut findings = reader.errors;
        let itself = self.original.as_ref().map(|entry| &entry.id);
        // A field that could not be read is not also missing.
        let mut more = check(&draft, Surroundings { itself, ..around });
        more.retain(|f| f.field.is_none() || !findings.iter().any(|error| error.field == f.field));
        findings.extend(more);
        Reading { draft, findings }
    }

    /// Whether to show a finding already. A form that is still being filled in is not wrong.
    pub fn is_due(&self, finding: &Finding) -> bool {
        self.attempted
            || match finding.field {
                None => false,
                Some(field) => finding.level == Level::Warning || !self.input(field).is_empty(),
            }
    }

    /// Tries to finish. If there are mistakes, goes to the first one.
    pub fn finish(&mut self, around: Surroundings<'_>) -> Option<Reading> {
        self.attempted = true;
        let reading = self.read(around);
        if !has_errors(&reading.findings) {
            return Some(reading);
        }
        let wrong = |row: &Row| {
            let Row::Text(field) = row else { return false };
            let is_it = |f: &Finding| f.level == Level::Error && f.field == Some(*field);
            reading.findings.iter().any(is_it)
        };
        if !self.rows().iter().any(wrong) {
            self.advanced = true;
        }
        if let Some(row) = self.rows().into_iter().find(wrong) {
            self.focus = row;
        }
        None
    }
}

struct Reader<'a> {
    form: &'a Form,
    errors: Vec<Finding>,
}

impl Reader<'_> {
    fn field<T>(&mut self, field: Field, parse: fn(&str) -> Result<T, String>) -> Option<T> {
        let text = self.form.input(field).text();
        if text.is_empty() {
            return None;
        }
        parse(text).map_err(|message| self.errors.push(Finding::error(field, message))).ok()
    }

    fn nets(&mut self, field: Field) -> Vec<ipnet::IpNet> {
        self.field(field, |text| items(text).map(parse_net).collect()).unwrap_or_default()
    }

    fn secret(&mut self, field: Field, secret: &SecretInput) -> Secret {
        if secret.input.is_empty() {
            return secret.stored.clone();
        }
        self.field(field, parse_secret_key).map_or(Secret::None, Secret::Known)
    }

    fn peer(&mut self, index: usize) -> WgPeer {
        let peer = &self.form.peers[index];
        let field = |field| Field::Peer(index, field);
        WgPeer {
            public_key: self.field(field(PeerField::PublicKey), parse_public_key),
            allowed_ips: self.nets(field(PeerField::AllowedIps)),
            endpoint: self.field(field(PeerField::Endpoint), str::parse),
            preshared_key: self.secret(field(PeerField::PresharedKey), &peer.preshared_key),
            keepalive: self.field(field(PeerField::Keepalive), parse_keepalive).unwrap_or(0),
            stored_as: peer.stored_as,
        }
    }
}
