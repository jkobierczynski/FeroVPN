//! What the interface shows and what each key does. No terminal and no backend here:
//! keys and events go in, commands for [`super::work`] come out.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ferovpn_core::backend::Saved;
use ferovpn_core::check::{Finding, Surroundings, check, has_errors};
use ferovpn_core::import::Import;
use ferovpn_core::profile::{
    ConnState, Draft, LocalNetwork, Profile, ProfileChange, ProfileEntry, ProfileId, Status,
};
use ferovpn_core::review::{Difference, differences};
use ferovpn_core::secrets::SecretRequest;
use ferovpn_core::wireguard::interface_name;
use ferovpn_core::{Error, t};

use super::form::Form;
use super::input::Input;
use super::theme::Theme;
use crate::ssh;

/// Work that takes time.
#[derive(Debug, Clone)]
pub enum Command {
    Refresh,
    RefreshStatus,
    Connect(ProfileId),
    Disconnect(ProfileId),
    Reconnect(ProfileId),
    Delete(ProfileId),
    /// Reads a profile with its secrets, to edit it.
    Open(ProfileId),
    Save(Box<ProfileChange>),
    ReadFile(PathBuf),
    /// Looks for files whose path starts with this text.
    Complete(String),
    Export {
        id: ProfileId,
        path: PathBuf,
        with_secrets: bool,
    },
}

#[derive(Debug)]
pub struct Overview {
    pub entries: Vec<ProfileEntry>,
    pub statuses: HashMap<ProfileId, Status>,
    pub networks: Vec<LocalNetwork>,
}

/// The result of a [`Command`].
#[derive(Debug)]
pub enum Event {
    Refreshed(Result<Overview, Error>),
    StatusRefreshed(HashMap<ProfileId, Status>),
    /// The end of connecting or disconnecting.
    Switched(ProfileId, Result<(), Error>),
    Deleted(Result<(), Error>),
    Opened(Result<Box<ProfileEntry>, Error>),
    Saved(Result<Saved, Error>),
    FileRead(PathBuf, Result<Box<Import>, String>),
    Completed {
        text: String,
        files: Vec<String>,
    },
    Exported(PathBuf, Result<Completeness, String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completeness {
    Complete,
    /// NetworkManager does not have all the keys.
    KeysMissing,
}

pub enum Screen {
    Main,
    Editor(Box<Form>),
    ImportPath { path: Input, files: Vec<String>, error: Option<String> },
    Import { import: Box<Import>, scroll: u16 },
    Review(Box<Review>),
    Export { id: ProfileId, path: Input, with_secrets: bool, error: Option<String> },
}

pub struct Review {
    pub change: ProfileChange,
    pub differences: Vec<Difference>,
    pub findings: Vec<Finding>,
    pub scroll: u16,
    /// Where `Esc` goes back to.
    form: Form,
}

pub enum Popup {
    Help,
    /// Which type a new profile gets.
    NewType,
    Message(String),
    Confirm {
        question: String,
        command: Command,
    },
    /// Leaving the editor would lose what was typed.
    Discard,
}

/// A password or code that a connection is waiting for.
pub struct Prompt {
    pub request: SecretRequest,
    /// One for each field.
    pub inputs: Vec<Input>,
    pub focus: usize,
}

pub struct App {
    pub theme: Theme,
    pub entries: Vec<ProfileEntry>,
    pub statuses: HashMap<ProfileId, Status>,
    networks: Vec<LocalNetwork>,
    /// Why the last attempt to connect failed.
    pub failures: HashMap<ProfileId, String>,
    /// Profiles that are being connected or disconnected now.
    pub switching: HashSet<ProfileId>,
    /// The list cannot be read at all.
    pub offline: Option<String>,

    /// The position in [`App::shown`].
    pub selected: usize,
    pub filter: Input,
    pub filtering: bool,
    pub screen: Screen,
    pub popup: Option<Popup>,
    /// The first is shown, above everything else.
    pub prompts: VecDeque<Prompt>,
    /// Shown until the next key.
    pub notice: Option<String>,
    /// Waiting for a result that changes the screen, so keys wait too.
    pub busy: bool,
    pub quit: bool,
    ssh_addresses: Vec<IpAddr>,
    /// Selected as soon as it appears in the list.
    select_next: Option<ProfileId>,
}

impl App {
    pub fn new(theme: Theme, ssh_addresses: Vec<IpAddr>) -> Self {
        Self {
            theme,
            entries: Vec::new(),
            statuses: HashMap::new(),
            networks: Vec::new(),
            failures: HashMap::new(),
            switching: HashSet::new(),
            offline: None,
            selected: 0,
            filter: Input::default(),
            filtering: false,
            screen: Screen::Main,
            popup: None,
            prompts: VecDeque::new(),
            notice: None,
            busy: false,
            quit: false,
            ssh_addresses,
            select_next: None,
        }
    }

    /// The profiles that match the filter.
    pub fn shown(&self) -> Vec<&ProfileEntry> {
        let filter = self.filter.text().to_lowercase();
        let matches = |entry: &&ProfileEntry| {
            entry.name.to_lowercase().contains(&filter)
                || entry.kind().to_string().to_lowercase().contains(&filter)
        };
        self.entries.iter().filter(matches).collect()
    }

    pub fn current(&self) -> Option<&ProfileEntry> {
        self.shown().get(self.selected).copied()
    }

    pub fn status(&self, id: &ProfileId) -> Status {
        self.statuses.get(id).cloned().unwrap_or_default()
    }

    pub fn around(&self) -> Surroundings<'_> {
        Surroundings { networks: &self.networks, profiles: &self.entries, itself: None }
    }

    pub fn findings(&self, entry: &ProfileEntry) -> Vec<Finding> {
        let around = Surroundings { itself: Some(&entry.id), ..self.around() };
        entry.draft().map(|draft| check(&draft, around)).unwrap_or_default()
    }

    // --- results ---

    pub fn event(&mut self, event: Event) -> Option<Command> {
        match event {
            Event::Refreshed(Ok(overview)) => self.refreshed(overview),
            Event::Refreshed(Err(e)) => {
                self.offline = Some(e.to_string());
                self.entries.clear();
                self.statuses.clear();
            }
            Event::StatusRefreshed(statuses) => self.statuses = statuses,
            Event::Switched(id, result) => {
                self.switching.remove(&id);
                match result {
                    Ok(()) => drop(self.failures.remove(&id)),
                    Err(e) => {
                        self.popup = Some(Popup::Message(e.to_string()));
                        self.failures.insert(id, e.to_string());
                    }
                }
                return Some(Command::Refresh);
            }
            Event::Deleted(result) => {
                match result {
                    Ok(()) => self.notice = Some(t!("deleted")),
                    Err(e) => self.popup = Some(Popup::Message(e.to_string())),
                }
                return Some(Command::Refresh);
            }
            Event::Opened(result) => {
                self.busy = false;
                match result {
                    Ok(entry) => match Form::edit(*entry) {
                        Some(form) => self.screen = Screen::Editor(Box::new(form)),
                        None => self.popup = Some(Popup::Message(t!("not-editable"))),
                    },
                    Err(e) => self.popup = Some(Popup::Message(e.to_string())),
                }
            }
            Event::Saved(result) => return self.saved(result),
            Event::FileRead(path, result) => {
                self.busy = false;
                match (result, &mut self.screen) {
                    (Ok(mut import), _) => {
                        import.avoid_used_interface(&self.entries);
                        self.screen = Screen::Import { import, scroll: 0 };
                    }
                    (Err(e), Screen::ImportPath { error, .. }) => {
                        *error = Some(t!("file-error", path = path.display(), reason = e));
                    }
                    _ => {}
                }
            }
            Event::Completed { text, files } => {
                if let Screen::ImportPath { path, files: shown, .. } = &mut self.screen
                    && path.text() == text
                {
                    let common = common_start(&files);
                    if common.len() > text.len() {
                        *path = Input::new(&common);
                    }
                    *shown = files;
                }
            }
            Event::Exported(path, result) => {
                self.busy = false;
                match result {
                    Ok(completeness) => {
                        self.screen = Screen::Main;
                        self.notice = Some(t!("exported", path = path.display()));
                        if completeness == Completeness::KeysMissing {
                            self.popup = Some(Popup::Message(t!("export-incomplete")));
                        }
                    }
                    Err(e) => {
                        if let Screen::Export { error, .. } = &mut self.screen {
                            *error = Some(e);
                        }
                    }
                }
            }
        }
        None
    }

    fn refreshed(&mut self, overview: Overview) {
        let selected = self.select_next.take().or_else(|| Some(self.current()?.id.clone()));
        self.offline = None;
        self.entries = overview.entries;
        self.statuses = overview.statuses;
        self.networks = overview.networks;
        let shown = self.shown();
        let position = selected.and_then(|id| shown.iter().position(|entry| entry.id == id));
        let last = shown.len().saturating_sub(1);
        self.selected = position.unwrap_or(self.selected.min(last));
    }

    fn saved(&mut self, result: Result<Saved, Error>) -> Option<Command> {
        self.busy = false;
        match result {
            Ok(saved) => {
                self.screen = Screen::Main;
                self.filter.clear();
                self.notice = Some(t!("saved"));
                if let Some(warning) = saved.verification.warning() {
                    self.popup = Some(Popup::Message(warning));
                } else if self.status(&saved.id).state == ConnState::Up {
                    let question = match self.carries_ssh(&saved.id) {
                        true => t!("reconnect-question-ssh"),
                        false => t!("reconnect-question"),
                    };
                    let command = Command::Reconnect(saved.id.clone());
                    self.popup = Some(Popup::Confirm { question, command });
                }
                self.select_next = Some(saved.id);
                Some(Command::Refresh)
            }
            // The review stays open, so nothing that was typed is lost.
            Err(e) => {
                self.popup = Some(Popup::Message(e.to_string()));
                None
            }
        }
    }

    fn carries_ssh(&self, id: &ProfileId) -> bool {
        ssh::is_carried_by(&self.ssh_addresses, &self.status(id))
    }

    // --- keys ---

    pub fn paste(&mut self, text: &str) {
        if let Some(prompt) = self.prompts.front_mut() {
            if let Some(input) = prompt.inputs.get_mut(prompt.focus) {
                input.insert(text);
            }
            return;
        }
        if self.popup.is_some() || self.busy {
            return;
        }
        match &mut self.screen {
            Screen::Editor(form) => form.paste(text),
            Screen::ImportPath { path, .. } | Screen::Export { path, .. } => path.insert(text),
            Screen::Main if self.filtering => self.filter.insert(text),
            _ => {}
        }
    }

    /// Asks the user for what a connection needs.
    pub fn ask(&mut self, request: SecretRequest) {
        let inputs = vec![Input::default(); request.fields.len()];
        self.prompts.push_back(Prompt { request, inputs, focus: 0 });
    }

    /// Waits until the question on the screen no longer needs an answer.
    pub async fn withdrawn(&mut self) {
        match self.prompts.front_mut() {
            Some(prompt) => prompt.request.withdrawn().await,
            None => std::future::pending().await,
        }
    }

    pub fn drop_withdrawn(&mut self) {
        self.prompts.retain(|prompt| !prompt.request.is_withdrawn());
    }

    pub fn key(&mut self, key: KeyEvent) -> Option<Command> {
        if !self.prompts.is_empty() {
            self.prompt_key(key);
            return None;
        }
        self.notice = None;
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            // In the editor this asks first, like Esc.
            if !matches!(self.screen, Screen::Editor(_)) || self.popup.is_some() || self.busy {
                self.quit = true;
                return None;
            }
            return self.key(KeyCode::Esc.into());
        }
        if self.popup.is_some() {
            return self.popup_key(key);
        }
        if self.busy {
            return None;
        }
        match &mut self.screen {
            Screen::Main if self.filtering => self.filter_key(key),
            Screen::Main => return self.main_key(key),
            Screen::Editor(_) => self.editor_key(key),
            Screen::Review(_) => return self.review_key(key),
            Screen::Import { .. } => return self.import_key(key),
            Screen::ImportPath { path, .. } => match key.code {
                KeyCode::Esc => self.screen = Screen::Main,
                KeyCode::Enter if !path.is_empty() => {
                    let path = crate::files::expand_home(path.text());
                    self.busy = true;
                    return Some(Command::ReadFile(path));
                }
                KeyCode::Tab => return Some(Command::Complete(path.text().to_owned())),
                _ => drop(path.key(key)),
            },
            Screen::Export { id, path, with_secrets, .. } => match key.code {
                KeyCode::Esc => self.screen = Screen::Main,
                KeyCode::Tab => *with_secrets = !*with_secrets,
                KeyCode::Enter if !path.is_empty() => {
                    let path = crate::files::expand_home(path.text());
                    self.busy = true;
                    let (id, with_secrets) = (id.clone(), *with_secrets);
                    return Some(Command::Export { id, path, with_secrets });
                }
                _ => drop(path.key(key)),
            },
        }
        None
    }

    fn prompt_key(&mut self, key: KeyEvent) {
        let Some(prompt) = self.prompts.front_mut() else { return };
        let last = prompt.inputs.len().saturating_sub(1);
        let is_ctrl_c =
            key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            // Dropping the question ends the attempt to connect.
            KeyCode::Esc => drop(self.prompts.pop_front()),
            _ if is_ctrl_c => drop(self.prompts.pop_front()),
            KeyCode::Up | KeyCode::BackTab => prompt.focus = prompt.focus.saturating_sub(1),
            KeyCode::Down | KeyCode::Tab => prompt.focus = (prompt.focus + 1).min(last),
            KeyCode::Enter if prompt.focus < last => prompt.focus += 1,
            KeyCode::Enter => {
                let Some(prompt) = self.prompts.pop_front() else { return };
                let answers = prompt.inputs.iter().map(|input| input.exact().to_owned().into());
                // Fails only if the answer came too late.
                let _ = prompt.request.answer.send(answers.collect());
            }
            _ => {
                if let Some(input) = prompt.inputs.get_mut(prompt.focus) {
                    input.key(key);
                }
            }
        }
    }

    fn popup_key(&mut self, key: KeyEvent) -> Option<Command> {
        let yes = matches!(key.code, KeyCode::Char('y' | 'Y'));
        let no = matches!(key.code, KeyCode::Char('n' | 'N') | KeyCode::Esc);
        match self.popup.take()? {
            Popup::NewType => {
                self.screen = Screen::Editor(Box::new(match key.code {
                    KeyCode::Char('w' | 'W') => Form::new_wireguard(&self.entries),
                    KeyCode::Char('o' | 'O') => Form::new_openvpn(),
                    _ => return None,
                }));
            }
            Popup::Help | Popup::Message(_) => {}
            Popup::Confirm { command, .. } if yes => return self.start(command),
            Popup::Discard if yes => self.screen = Screen::Main,
            // Any other key could be a slip.
            popup if !no => self.popup = Some(popup),
            _ => {}
        }
        None
    }

    /// Notes that a connection is changing, so that the list shows it at once.
    fn start(&mut self, command: Command) -> Option<Command> {
        if let Command::Connect(id) | Command::Disconnect(id) | Command::Reconnect(id) = &command {
            self.failures.remove(id);
            self.switching.insert(id.clone());
        }
        Some(command)
    }

    fn filter_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Enter => self.filtering = false,
            KeyCode::Esc => {
                self.filtering = false;
                self.filter.clear();
            }
            _ => drop(self.filter.key(key)),
        }
        self.selected = 0;
    }

    fn main_key(&mut self, key: KeyEvent) -> Option<Command> {
        let last = self.shown().len().saturating_sub(1);
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Esc if !self.filter.is_empty() => self.filter.clear(),
            KeyCode::Esc => self.quit = true,
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.selected = (self.selected + 1).min(last),
            KeyCode::Home => self.selected = 0,
            KeyCode::End => self.selected = last,
            KeyCode::Char('/') => self.filtering = true,
            KeyCode::Char('?') => self.popup = Some(Popup::Help),
            KeyCode::Char('n') => self.popup = Some(Popup::NewType),
            KeyCode::Char('i') => {
                let (path, files) = (Input::default(), Vec::new());
                self.screen = Screen::ImportPath { path, files, error: None };
                return Some(Command::Complete(String::new()));
            }
            KeyCode::Enter => return self.toggle(),
            KeyCode::Char('e' | 'o' | 'x') => return self.change_current(key.code),
            _ => {}
        }
        None
    }

    fn toggle(&mut self) -> Option<Command> {
        let id = self.current()?.id.clone();
        if self.switching.contains(&id) {
            return None;
        }
        if self.status(&id).state == ConnState::Down {
            return self.start(Command::Connect(id));
        }
        if self.carries_ssh(&id) {
            let question = t!("disconnect-question-ssh");
            self.popup = Some(Popup::Confirm { question, command: Command::Disconnect(id) });
            return None;
        }
        self.start(Command::Disconnect(id))
    }

    fn change_current(&mut self, key: KeyCode) -> Option<Command> {
        let entry = self.current()?;
        let id = entry.id.clone();
        match key {
            KeyCode::Char('x') => {
                let question = t!("delete-question", name = entry.name);
                self.popup = Some(Popup::Confirm { question, command: Command::Delete(id) });
            }
            _ if entry.draft().is_none() => {
                self.popup = Some(Popup::Message(t!("not-editable")));
            }
            KeyCode::Char('e') => {
                self.busy = true;
                return Some(Command::Open(id));
            }
            _ if !matches!(entry.profile, Profile::WireGuard(_)) => {
                self.popup = Some(Popup::Message(t!("no-export", kind = entry.kind())));
            }
            _ => {
                let path = Input::new(&format!("{}.conf", interface_name(&entry.name)));
                self.screen = Screen::Export { id, path, with_secrets: false, error: None };
            }
        }
        None
    }

    fn editor_key(&mut self, key: KeyEvent) {
        let around =
            Surroundings { networks: &self.networks, profiles: &self.entries, itself: None };
        let Screen::Editor(form) = &mut self.screen else { return };
        match key.code {
            KeyCode::Esc if form.changed => self.popup = Some(Popup::Discard),
            KeyCode::Esc => self.screen = Screen::Main,
            KeyCode::Char('s') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                let Some(reading) = form.finish(around) else { return };
                let old = form.original.as_ref().and_then(ProfileEntry::draft);
                let differences = differences(old.as_ref(), &reading.draft);
                if differences.is_empty() {
                    self.screen = Screen::Main;
                    self.notice = Some(t!("nothing-changed"));
                    return;
                }
                let form = Form::clone(form);
                self.screen = review(reading.draft, differences, reading.findings, form);
            }
            _ => form.key(key),
        }
    }

    fn review_key(&mut self, key: KeyEvent) -> Option<Command> {
        let Screen::Review(review) = &mut self.screen else { return None };
        match key.code {
            KeyCode::Enter => {
                self.busy = true;
                return Some(Command::Save(Box::new(review.change.clone())));
            }
            KeyCode::Esc => self.screen = Screen::Editor(Box::new(review.form.clone())),
            _ => scroll_key(key, &mut review.scroll),
        }
        None
    }

    fn import_key(&mut self, key: KeyEvent) -> Option<Command> {
        let around = self.around();
        let Screen::Import { import, .. } = &self.screen else { return None };
        match key.code {
            KeyCode::Esc => self.screen = Screen::Main,
            KeyCode::Char('e') => {
                self.screen = Screen::Editor(Box::new(editor_for(import)));
            }
            KeyCode::Enter if has_errors(&import.all_findings(around)) => {
                self.popup = Some(Popup::Message(t!("import-has-errors")));
            }
            KeyCode::Enter => {
                let change = ProfileChange::Create(import.draft.clone());
                self.busy = true;
                return Some(Command::Save(Box::new(change)));
            }
            _ => {
                if let Screen::Import { scroll, .. } = &mut self.screen {
                    scroll_key(key, scroll);
                }
            }
        }
        None
    }
}

fn scroll_key(key: KeyEvent, scroll: &mut u16) {
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => *scroll = scroll.saturating_add(1),
        KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
        KeyCode::PageDown => *scroll = scroll.saturating_add(10),
        KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
        _ => {}
    }
}

fn editor_for(import: &Import) -> Form {
    // What was in the file exists nowhere in NetworkManager yet, so leaving asks first.
    let mut form = Form::from_draft(import.draft.clone());
    (form.changed, form.attempted) = (true, true);
    form
}

fn review(
    draft: Draft,
    differences: Vec<Difference>,
    findings: Vec<Finding>,
    form: Form,
) -> Screen {
    let change = match form.original.clone() {
        Some(original) => ProfileChange::Update { original: Box::new(original), draft },
        None => ProfileChange::Create(draft),
    };
    Screen::Review(Box::new(Review { change, differences, findings, scroll: 0, form }))
}

fn common_start(texts: &[String]) -> String {
    let Some((first, rest)) = texts.split_first() else { return String::new() };
    let same = |(at, c): &(usize, char)| rest.iter().all(|text| text[*at..].starts_with(*c));
    first.char_indices().take_while(same).map(|(_, c)| c).collect()
}
