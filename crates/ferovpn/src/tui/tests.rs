//! Drives the interface with keys and compares what an 80×24 terminal shows.

use std::sync::Arc;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ferovpn_core::backend::Saved;
use ferovpn_core::profile::{
    ConnState, Draft, Kind, LocalNetwork, Profile, ProfileChange, ProfileEntry, ProfileId,
    RawSettings, Status, Traffic,
};
use ferovpn_core::wireguard::Secret;
use ferovpn_core::{Error, Verification, conf};
use insta::assert_snapshot;
use ratatui::Terminal;
use ratatui::backend::TestBackend;

use super::app::{App, Command, Event, Overview, Popup, Screen};
use super::theme::Theme;
use super::view;

const CONF: &str = "[Interface]
PrivateKey = +H8vNQZtXqbpjcfzKTes7LbAB0HRzbimp6+tR2sj9Hg=
Address = 10.20.0.2/24
[Peer]
PublicKey = kfyaOhgr8EVrkwvLlTuQgHITHieKfM5mPrtxLW4anW0=
AllowedIPs = 10.20.0.0/16
Endpoint = wg.example.com:51820
";
const PEER_KEY: &str = "kfyaOhgr8EVrkwvLlTuQgHITHieKfM5mPrtxLW4anW0=";

fn entry(id: &str, name: &str, profile: Profile) -> ProfileEntry {
    ProfileEntry {
        id: ProfileId(id.into()),
        name: name.into(),
        autoconnect: false,
        profile,
        problem: None,
        raw: RawSettings(Arc::new(())),
    }
}

fn other(id: &str, name: &str, kind: Kind) -> ProfileEntry {
    let (gateway, user) = (Some("vpn.example.com".into()), Some("jdoe".into()));
    entry(id, name, Profile::Other { kind, gateway, user })
}

/// As `Command::Open` returns it: with secrets.
fn home() -> ProfileEntry {
    let mut wireguard = conf::parse(CONF, "wg0").draft.wireguard;
    wireguard.peers[0].stored_as = wireguard.peers[0].public_key;
    entry("1", "home-wg", Profile::WireGuard(wireguard))
}

fn overview() -> Overview {
    let mut home = home();
    if let Profile::WireGuard(wireguard) = &mut home.profile {
        wireguard.private_key = Secret::Hidden;
    }
    let mut broken = other("4", "customer-b", Kind::Ikev2);
    broken.problem = Some("the plugin is not installed".into());
    let up = Status {
        state: ConnState::Up,
        interface: Some("wg0".into()),
        addresses: vec!["10.20.0.2".parse().unwrap()],
        traffic: Some(Traffic { received: 2048, sent: 512 }),
    };
    Overview {
        entries: vec![
            broken,
            home,
            other("3", "lab \u{1b}[31mred", Kind::OpenVpn),
            other("2", "office-hq", Kind::OpenConnect),
        ],
        statuses: [(ProfileId("1".into()), up)].into(),
        networks: vec![LocalNetwork {
            interface: "eth0".into(),
            net: "192.168.1.7/24".parse().unwrap(),
        }],
    }
}

fn app() -> App {
    let mut app = App::new(Theme { color: true, ascii: false }, Vec::new());
    app.event(Event::Refreshed(Ok(overview())));
    app
}

fn screen(app: &App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal.draw(|frame| view::draw(app, frame)).unwrap();
    terminal.backend().to_string()
}

fn press(app: &mut App, code: KeyCode) -> Option<Command> {
    app.key(code.into())
}

fn ctrl(app: &mut App, c: char) -> Option<Command> {
    app.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL))
}

fn write(app: &mut App, text: &str) {
    text.chars().for_each(|c| drop(press(app, KeyCode::Char(c))));
}

/// Fills in a form for a new profile, starting from the main screen.
fn fill_in(app: &mut App) {
    press(app, KeyCode::Char('n'));
    write(app, "branch");
    press(app, KeyCode::Tab);
    press(app, KeyCode::Tab);
    write(app, "10.9.0.2/24");
    for _ in 0..3 {
        press(app, KeyCode::Down);
    }
    app.paste(&format!("{PEER_KEY}\n"));
    press(app, KeyCode::Enter);
    write(app, "vpn.example.com:51820");
    press(app, KeyCode::Enter);
    write(app, "192.168.0.0/16");
}

/// Hides the generated key, which differs each time.
fn without_own_key(app: &App, text: String) -> String {
    let Screen::Editor(form) = &app.screen else { return text };
    match form.own_public_key() {
        Some(key) => text.replace(&key.to_string(), &format!("{:44}", "(generated key)")),
        None => text,
    }
}

// --- screens ---

#[test]
fn main_screen() {
    let mut app = app();
    press(&mut app, KeyCode::Down);
    assert_snapshot!(screen(&app));
}

#[test]
fn main_screen_in_ascii() {
    let mut app = app();
    app.theme = Theme { color: false, ascii: true };
    let text = screen(&app);
    assert!(text.is_ascii(), "{text}");
    assert_snapshot!(text);
}

#[test]
fn editor_with_a_new_profile() {
    let mut app = app();
    fill_in(&mut app);
    let text = screen(&app);
    assert_snapshot!(without_own_key(&app, text));
}

#[test]
fn review_of_a_new_profile() {
    let mut app = app();
    fill_in(&mut app);
    ctrl(&mut app, 's');
    assert_snapshot!(screen(&app));
}

#[test]
fn import_with_things_that_cannot_be_carried_over() {
    let mut app = app();
    press(&mut app, KeyCode::Char('i'));
    let text = CONF.replace("Address", "PostUp = echo hi\nTable = 7\nAddress");
    let import = conf::parse(&text, "office");
    app.event(Event::FileRead("office.conf".into(), Ok(Box::new(import))));
    assert_snapshot!(screen(&app));
}

#[test]
fn help() {
    let mut app = app();
    press(&mut app, KeyCode::Char('?'));
    assert_snapshot!(screen(&app));
}

#[test]
fn every_screen_survives_any_size() {
    let mut app = app();
    let sizes = |app: &App| {
        for (width, height) in [(1, 1), (5, 3), (20, 5), (30, 8), (80, 24), (300, 100)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal.draw(|frame| view::draw(app, frame)).unwrap();
        }
    };
    sizes(&app);
    press(&mut app, KeyCode::Char('?'));
    sizes(&app);
    press(&mut app, KeyCode::Esc);
    fill_in(&mut app);
    sizes(&app);
    ctrl(&mut app, 's');
    sizes(&app);
}

// --- connecting ---

#[test]
fn enter_connects_and_disconnects() {
    let mut app = app();
    let id = |app: &App| app.current().unwrap().id.0.clone();
    assert_eq!(id(&app), "4");
    assert!(matches!(press(&mut app, KeyCode::Enter), Some(Command::Connect(_))));
    // Not twice.
    assert!(press(&mut app, KeyCode::Enter).is_none());
    app.event(Event::Switched(ProfileId("4".into()), Err(Error::ConnectFailed("no luck".into()))));
    assert!(screen(&app).contains("no luck"));
    press(&mut app, KeyCode::Esc);

    press(&mut app, KeyCode::Char('j'));
    assert_eq!(id(&app), "1");
    assert!(matches!(press(&mut app, KeyCode::Enter), Some(Command::Disconnect(_))));
}

#[test]
fn disconnecting_the_ssh_session_asks_first() {
    let addresses = vec!["10.20.0.2".parse().unwrap()];
    let mut app = App::new(Theme { color: true, ascii: false }, addresses);
    app.event(Event::Refreshed(Ok(overview())));
    press(&mut app, KeyCode::Down);
    assert!(press(&mut app, KeyCode::Enter).is_none());
    assert!(matches!(app.popup, Some(Popup::Confirm { .. })));
    // Another key is not an answer.
    assert!(press(&mut app, KeyCode::Enter).is_none());
    assert!(matches!(press(&mut app, KeyCode::Char('y')), Some(Command::Disconnect(_))));
}

#[test]
fn deleting_asks_first() {
    let mut app = app();
    assert!(press(&mut app, KeyCode::Char('x')).is_none());
    assert!(press(&mut app, KeyCode::Char('n')).is_none());
    assert!(app.popup.is_none());
    press(&mut app, KeyCode::Char('x'));
    assert!(matches!(press(&mut app, KeyCode::Char('y')), Some(Command::Delete(_))));
}

// --- editing ---

fn save(app: &mut App) -> Draft {
    assert!(ctrl(app, 's').is_none());
    assert!(matches!(app.screen, Screen::Review(_)), "{}", screen(app));
    let Some(Command::Save(change)) = press(app, KeyCode::Enter) else { panic!("not saved") };
    match *change {
        ProfileChange::Create(draft) | ProfileChange::Update { draft, .. } => draft,
    }
}

#[test]
fn a_new_profile_is_what_was_typed() {
    let mut app = app();
    fill_in(&mut app);
    let draft = save(&mut app);
    assert_eq!(draft.name, "branch");
    // wg0 is taken.
    assert_eq!(draft.wireguard.interface, "wg1");
    assert!(draft.wireguard.private_key.known().is_some());
    let peer = &draft.wireguard.peers[0];
    assert_eq!(peer.public_key.unwrap().to_string(), PEER_KEY);
    assert_eq!(peer.endpoint.as_ref().unwrap().to_string(), "vpn.example.com:51820");
}

#[test]
fn mistakes_keep_the_editor_open() {
    let mut app = app();
    press(&mut app, KeyCode::Char('n'));
    let text = screen(&app);
    assert!(!text.contains("Error"), "an empty form is not wrong yet: {text}");
    ctrl(&mut app, 's');
    assert!(matches!(app.screen, Screen::Editor(_)));
    assert!(screen(&app).contains("Error: Name: is required"));
    write(&mut app, "x");
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Tab);
    write(&mut app, "10.0.0.300");
    assert!(screen(&app).contains("\"10.0.0.300\" is not an address"));
}

#[test]
fn a_mistake_in_a_hidden_field_shows_it() {
    let mut app = app();
    fill_in(&mut app);
    ctrl(&mut app, 't');
    let Screen::Editor(form) = &mut app.screen else { panic!() };
    form.focus = super::form::Row::Text(ferovpn_core::check::Field::Mtu);
    write(&mut app, "9");
    ctrl(&mut app, 't');
    assert!(!screen(&app).contains("  MTU "));
    ctrl(&mut app, 's');
    assert!(screen(&app).contains("> MTU "));
}

fn open_home(app: &mut App) {
    press(app, KeyCode::Down);
    assert!(matches!(press(app, KeyCode::Char('e')), Some(Command::Open(_))));
    app.event(Event::Opened(Ok(Box::new(home()))));
}

#[test]
fn editing_changes_only_what_was_touched() {
    let mut app = app();
    open_home(&mut app);
    write(&mut app, "-2");
    let draft = save(&mut app);
    let expected = Draft { name: "home-wg-2".into(), ..home().draft().unwrap() };
    assert_eq!(draft, expected);
}

#[test]
fn nothing_is_saved_without_changes() {
    let mut app = app();
    open_home(&mut app);
    ctrl(&mut app, 's');
    assert!(matches!(app.screen, Screen::Main));
}

#[test]
fn keys_are_never_shown() {
    let mut app = app();
    open_home(&mut app);
    press(&mut app, KeyCode::Tab);
    let secret = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    app.paste(secret);
    let text = screen(&app);
    assert!(!text.contains("yAnz5") && text.contains("****"), "{text}");
    ctrl(&mut app, 's');
    let text = screen(&app);
    assert!(!text.contains("yAnz5") && !text.contains("+H8vNQ"), "{text}");
    assert!(text.contains("(hidden) → (new)"), "{text}");
}

#[test]
fn leaving_a_changed_form_asks_first() {
    let mut app = app();
    fill_in(&mut app);
    ctrl(&mut app, 'c');
    assert!(matches!(app.popup, Some(Popup::Discard)) && !app.quit);
    press(&mut app, KeyCode::Char('n'));
    assert!(matches!(app.screen, Screen::Editor(_)));
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Char('y'));
    assert!(matches!(app.screen, Screen::Main));
}

#[test]
fn a_failed_save_loses_nothing() {
    let mut app = app();
    fill_in(&mut app);
    save(&mut app);
    app.event(Event::Saved(Err(Error::Unavailable("gone".into()))));
    press(&mut app, KeyCode::Esc);
    assert!(matches!(app.screen, Screen::Review(_)));
    press(&mut app, KeyCode::Esc);
    assert!(screen(&app).contains("branch"));
}

#[test]
fn saving_an_active_profile_offers_to_reconnect() {
    let mut app = app();
    open_home(&mut app);
    write(&mut app, "-2");
    save(&mut app);
    let saved = Saved { id: ProfileId("1".into()), verification: Verification::Exact };
    assert!(matches!(app.event(Event::Saved(Ok(saved))), Some(Command::Refresh)));
    assert!(matches!(press(&mut app, KeyCode::Char('y')), Some(Command::Reconnect(_))));
}

#[test]
fn peers_can_be_added_and_removed() {
    let mut app = app();
    open_home(&mut app);
    ctrl(&mut app, 'n');
    write(&mut app, "x");
    assert!(screen(&app).contains("Peer 2"));
    ctrl(&mut app, 'x');
    ctrl(&mut app, 'x');
    assert!(!screen(&app).contains("Peer 1"));
}

// --- the rest ---

#[test]
fn filtering() {
    let mut app = app();
    press(&mut app, KeyCode::Char('/'));
    write(&mut app, "open");
    let names: Vec<_> = app.shown().iter().map(|entry| entry.id.0.as_str()).collect();
    assert_eq!(names, ["3", "2"]);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.current().unwrap().name, "office-hq");
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.shown().len(), 4);
    assert!(!app.quit);
}

#[test]
fn the_selection_follows_the_profile() {
    let mut app = app();
    press(&mut app, KeyCode::End);
    let mut changed = overview();
    changed.entries.remove(0);
    app.event(Event::Refreshed(Ok(changed)));
    assert_eq!(app.current().unwrap().name, "office-hq");
}

#[test]
fn a_missing_daemon_is_explained() {
    let mut app = app();
    app.event(Event::Refreshed(Err(Error::Unavailable("NetworkManager is not running".into()))));
    assert!(screen(&app).contains("NetworkManager is not running"));
}

#[test]
fn completing_a_path() {
    let mut app = app();
    press(&mut app, KeyCode::Char('i'));
    write(&mut app, "o");
    let files = vec!["office-a.conf".into(), "office-b.conf".into()];
    app.event(Event::Completed { text: "o".into(), files });
    let Some(Command::Complete(text)) = press(&mut app, KeyCode::Tab) else { panic!() };
    assert_eq!(text, "office-");
}
