//! The editor's form: every field as text or a choice, until the user saves.

mod openvpn;
mod wireguard;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ferovpn_core::check::{Field, Finding, Level, Surroundings, check, has_errors};
use ferovpn_core::key::PublicKey;
use ferovpn_core::profile::{Config, Draft, ProfileEntry};

use self::openvpn::OvpnForm;
use self::wireguard::WgForm;
use super::input::Input;

/// A line of the form that can have the focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    Text(Field),
    /// One of a few values. Space goes to the next.
    Choice(Field),
    Autoconnect,
    Routes,
}

/// What a [`Row::Choice`] says.
pub enum Choice {
    On(bool),
    Word(String),
}

/// Something that the form has without showing it. It stays until something is typed.
pub struct Kept {
    pub text: String,
    /// Whether the typed text is a secret.
    pub masked: bool,
}

#[derive(Clone)]
enum Body {
    WireGuard(Box<WgForm>),
    OpenVpn(Box<OvpnForm>),
}

#[derive(Clone)]
pub struct Form {
    /// The profile being edited. `None` for a new one.
    pub original: Option<ProfileEntry>,
    name: Input,
    autoconnect: bool,
    body: Body,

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
    pub fn new_wireguard(entries: &[ProfileEntry]) -> Self {
        Self::new(Config::WireGuard(wireguard::new_profile(entries)))
    }

    pub fn new_openvpn() -> Self {
        Self::new(Config::OpenVpn(openvpn::new_profile().into()))
    }

    fn new(config: Config) -> Self {
        Self::from_draft(Draft { name: String::new(), autoconnect: false, config })
    }

    pub fn edit(entry: ProfileEntry) -> Option<Self> {
        let form = Self::from_draft(entry.draft()?);
        Some(Self { original: Some(entry), ..form })
    }

    pub fn from_draft(draft: Draft) -> Self {
        let (body, advanced) = match draft.config {
            Config::WireGuard(profile) => {
                let advanced = wireguard::uses_advanced(&profile);
                (Body::WireGuard(Box::new(WgForm::new(profile))), advanced)
            }
            Config::OpenVpn(profile) => {
                let advanced = openvpn::uses_advanced(&profile);
                (Body::OpenVpn(Box::new(OvpnForm::new(*profile))), advanced)
            }
        };
        Self {
            original: None,
            name: Input::new(&draft.name),
            autoconnect: draft.autoconnect,
            body,
            focus: Row::Text(Field::Name),
            advanced,
            attempted: false,
            changed: false,
        }
    }

    pub fn is_wireguard(&self) -> bool {
        matches!(self.body, Body::WireGuard(_))
    }

    /// The lines that are shown, in order.
    pub fn rows(&self) -> Vec<Row> {
        let mut rows = vec![Row::Text(Field::Name)];
        rows.extend(match &self.body {
            Body::WireGuard(form) => form.rows(self.advanced),
            Body::OpenVpn(form) => form.rows(self.advanced),
        });
        rows
    }

    pub fn input(&self, field: Field) -> Option<&Input> {
        match (&self.body, field) {
            (_, Field::Name) => Some(&self.name),
            (Body::WireGuard(form), _) => form.input(field),
            (Body::OpenVpn(form), _) => form.input(field),
        }
    }

    fn input_mut(&mut self, field: Field) -> Option<&mut Input> {
        match (&mut self.body, field) {
            (_, Field::Name) => Some(&mut self.name),
            (Body::WireGuard(form), _) => form.input_mut(field),
            (Body::OpenVpn(form), _) => form.input_mut(field),
        }
    }

    pub fn choice(&self, row: Row) -> Option<Choice> {
        match (row, &self.body) {
            (Row::Autoconnect, _) => Some(Choice::On(self.autoconnect)),
            (Row::Routes, Body::WireGuard(form)) => Some(Choice::On(form.routes)),
            (Row::Choice(field), Body::OpenVpn(form)) => form.choice(field),
            _ => None,
        }
    }

    /// `None` for a field that shows everything it has.
    pub fn kept(&self, field: Field) -> Option<Kept> {
        match &self.body {
            Body::WireGuard(form) => form.kept(field),
            Body::OpenVpn(form) => form.kept(field),
        }
    }

    /// The public key that belongs to the private key in the form.
    pub fn own_public_key(&self) -> Option<PublicKey> {
        if let Body::WireGuard(form) = &self.body { form.own_public_key() } else { None }
    }

    pub fn key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match (key.code, &mut self.body) {
                (KeyCode::Char('t'), _) => self.set_advanced(!self.advanced),
                (KeyCode::Char('n'), Body::WireGuard(form)) => {
                    self.focus = form.add_peer();
                    self.changed = true;
                }
                (KeyCode::Char('x'), Body::WireGuard(form)) => {
                    if let Some(focus) = form.remove_peer(self.focus) {
                        self.focus = focus;
                        self.changed = true;
                    }
                }
                (KeyCode::Char('g'), Body::WireGuard(form)) => {
                    self.changed |= form.generate(self.focus);
                }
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
        if let Row::Text(field) = self.focus
            && let Some(input) = self.input_mut(field)
        {
            input.insert(text);
            self.changed = true;
        }
    }

    fn type_key(&mut self, key: KeyEvent) {
        let is_space = key.code == KeyCode::Char(' ');
        match (self.focus, &mut self.body) {
            (Row::Text(field), _) => {
                let removes = matches!(key.code, KeyCode::Backspace | KeyCode::Delete);
                let Some(input) = self.input_mut(field) else { return };
                if removes && input.is_empty() {
                    match &mut self.body {
                        Body::WireGuard(form) => form.forget(field),
                        Body::OpenVpn(form) => form.forget(field),
                    }
                } else if !input.key(key) {
                    return;
                }
            }
            _ if !is_space => return,
            (Row::Autoconnect, _) => self.autoconnect = !self.autoconnect,
            (Row::Routes, Body::WireGuard(form)) => form.routes = !form.routes,
            (Row::Choice(field), Body::OpenVpn(form)) => form.next(field),
            _ => return,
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

    /// Reads the fields and checks the result.
    pub fn read(&self, around: Surroundings<'_>) -> Reading {
        let mut findings = Vec::new();
        let config = match &self.body {
            Body::WireGuard(form) => Config::WireGuard(form.read(&mut findings)),
            Body::OpenVpn(form) => Config::OpenVpn(form.read(&mut findings).into()),
        };
        let name = self.name.text().to_owned();
        let draft = Draft { name, autoconnect: self.autoconnect, config };
        let itself = self.original.as_ref().map(|entry| &entry.id);
        // A field that could not be read is not also missing.
        let mut more = check(&draft, Surroundings { itself, ..around });
        more.retain(|f| f.field.is_none() || !findings.iter().any(|error| error.field == f.field));
        findings.extend(more);
        Reading { draft, findings }
    }

    /// Whether to show a finding already. A form that is still being filled in is not wrong.
    pub fn is_due(&self, finding: &Finding) -> bool {
        let is_filled = |field| self.input(field).is_some_and(|input| !input.is_empty());
        self.attempted
            || match finding.field {
                None => false,
                // An empty field gets this one until the user reaches it.
                Some(Field::User) => self.focus == Row::Text(Field::User),
                Some(field) => finding.level == Level::Warning || is_filled(field),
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
            let (Row::Text(field) | Row::Choice(field)) = row else { return false };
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

/// Reads what was typed. An empty field is not a mistake here.
fn parse<T>(
    findings: &mut Vec<Finding>,
    field: Field,
    input: &Input,
    parse: impl FnOnce(&str) -> Result<T, String>,
) -> Option<T> {
    if input.is_empty() {
        return None;
    }
    parse(input.text()).map_err(|message| findings.push(Finding::error(field, message))).ok()
}

fn number(number: Option<u32>) -> Input {
    Input::new(&number.map(|n| n.to_string()).unwrap_or_default())
}
