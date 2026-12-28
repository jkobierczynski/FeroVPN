//! Changes one setting through a mock NetworkManager and checks that nothing else moves.
//!
//! The mock behaves like the real daemon where it matters: an update replaces the
//! whole profile, secrets are left out of `GetSettings`, and an outdated form of a
//! setting wins over the current one. `real_nm.rs` checks the same against the daemon.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use ferovpn_core::{SaveError, Verification};
use ferovpn_nm::{Edit, NetworkManager, OpenProfile, Settings};
use proptest::prelude::*;
use std::os::unix::net::UnixStream;
use zbus::wire::{Array, OwnedObjectPath, OwnedVariant, Variant};
use zbus::{Connection, DBusError, Guid, connection, fdo, interface};

const UUID: &str = "11111111-2222-4333-8444-555555555555";
const PROFILE: &str = "/org/freedesktop/NetworkManager/Settings/1";
const ACTIVE: &str = "/org/freedesktop/NetworkManager/ActiveConnection/1";
const NO_REAPPLY: u32 = 0x40;
const BLOCK_AUTOCONNECT: u32 = 0x20;

type Section = BTreeMap<String, OwnedVariant>;

// --- the mock daemon ---

struct State {
    /// The full profile, secrets included.
    stored: Settings,
    version: Option<u64>,
    active: bool,
    writes: Vec<u32>,
    /// Returned by `GetSecrets` instead of the secrets.
    secrets_error: Option<fdo::Error>,
    /// Secrets that `GetSecrets` silently leaves out, by their name in `Settings::diff`.
    hidden_secret: Option<&'static str>,
    /// What another program does right after our first `GetSecrets`.
    after_secrets: Option<fn(&mut Settings)>,
    /// What another program does just before our update arrives.
    before_update: Option<fn(&mut Settings)>,
    /// A section the daemon forgets when it writes.
    forgets: Option<&'static str>,
}

impl State {
    fn other_program(&mut self, change: fn(&mut Settings)) {
        change(&mut self.stored);
        self.version = self.version.map(|v| v + 1);
    }
}

#[derive(Debug, DBusError)]
#[zbus(prefix = "org.freedesktop.NetworkManager.Settings")]
enum UpdateError {
    VersionIdMismatch(String),
}

type Shared = Arc<Mutex<State>>;

struct Root(Shared);
struct Service;
struct Profile(Shared);
struct Active;

#[interface(name = "org.freedesktop.NetworkManager")]
impl Root {
    #[zbus(property)]
    fn active_connections(&self) -> Vec<OwnedObjectPath> {
        let active = self.0.lock().unwrap().active;
        active.then(|| path(ACTIVE)).into_iter().collect()
    }
}

#[interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl Active {
    #[zbus(property)]
    fn connection(&self) -> OwnedObjectPath {
        path(PROFILE)
    }
}

#[interface(name = "org.freedesktop.NetworkManager.Settings")]
impl Service {
    fn get_connection_by_uuid(&self, uuid: &str) -> fdo::Result<OwnedObjectPath> {
        if uuid == UUID { Ok(path(PROFILE)) } else { Err(fdo::Error::UnknownObject("no".into())) }
    }
}

#[interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl Profile {
    fn get_settings(&self) -> Settings {
        let mut settings = split(&self.0.lock().unwrap().stored).0;
        // The daemon sends the outdated form along with the current one.
        for ip in settings.0.iter_mut().filter(|(name, _)| is_ip(name)).map(|(_, keys)| keys) {
            if let Some(dns) = ip.get("dns-data").cloned() {
                ip.insert("dns".into(), dns);
            }
        }
        settings
    }

    fn get_secrets(&self, setting_name: &str) -> fdo::Result<Settings> {
        let mut state = self.0.lock().unwrap();
        if let Some(e) = &state.secrets_error {
            return Err(e.clone());
        }
        // The real daemon does this too, although nothing was written.
        state.version = state.version.map(|v| v + 1);
        let mut secrets = split(&state.stored).1;
        secrets.0.retain(|section, _| section == setting_name);
        if let Some(hidden) = state.hidden_secret {
            remove_secret(&mut secrets, hidden);
        }
        if let Some(change) = state.after_secrets.take() {
            state.other_program(change);
        }
        Ok(secrets)
    }

    fn update2(
        &self,
        mut settings: Settings,
        flags: u32,
        args: HashMap<String, OwnedVariant>,
    ) -> Result<HashMap<String, OwnedVariant>, UpdateError> {
        let mut state = self.0.lock().unwrap();
        if let Some(change) = state.before_update.take() {
            state.other_program(change);
        }
        let expected: Option<u64> = args.get("version-id").and_then(|v| v.downcast_ref().ok());
        if expected.is_some() && expected != state.version {
            return Err(UpdateError::VersionIdMismatch("changed in the meantime".into()));
        }
        for ip in settings.0.iter_mut().filter(|(name, _)| is_ip(name)).map(|(_, keys)| keys) {
            if let Some(dns) = ip.remove("dns") {
                ip.insert("dns-data".into(), dns);
            }
        }
        if let Some(section) = state.forgets {
            settings.0.remove(section);
        }
        state.stored = settings;
        state.version = state.version.map(|v| v + 1);
        state.writes.push(flags);
        Ok(HashMap::new())
    }

    #[zbus(property)]
    fn version_id(&self) -> fdo::Result<u64> {
        let version = self.0.lock().unwrap().version;
        version.ok_or_else(|| fdo::Error::UnknownProperty("VersionId".into()))
    }
}

fn path(path: &'static str) -> OwnedObjectPath {
    path.try_into().unwrap()
}

fn is_ip(section: &str) -> bool {
    matches!(section, "ipv4" | "ipv6")
}

/// Separates a full profile into what `GetSettings` and `GetSecrets` return.
fn split(full: &Settings) -> (Settings, Settings) {
    let mut settings = full.clone();
    let mut secrets = Settings::default();
    if let Some(vpn) = settings.0.get_mut("vpn")
        && let Some(value) = vpn.remove("secrets")
    {
        secrets.0.entry("vpn".into()).or_default().insert("secrets".into(), value);
    }
    if let Some(wireguard) = settings.0.get_mut("wireguard") {
        let secret = secrets.0.entry("wireguard".into()).or_default();
        if let Some(key) = wireguard.remove("private-key") {
            secret.insert("private-key".into(), key);
        }
        if let Some(value) = wireguard.remove("peers") {
            let (mut public, mut private) = (Vec::new(), Vec::new());
            for mut peer in to_peers(&value) {
                let mut hidden = Section::from([("public-key".into(), peer["public-key"].clone())]);
                if let Some(key) = peer.remove("preshared-key") {
                    hidden.insert("preshared-key".into(), key);
                }
                public.push(peer);
                private.push(hidden);
            }
            wireguard.insert("peers".into(), peers(public));
            secret.insert("peers".into(), peers(private));
        }
    }
    (settings, secrets)
}

fn remove_secret(secrets: &mut Settings, name: &str) {
    if let Some(key) = name.strip_prefix("vpn.secrets.") {
        let vpn = secrets.0.get_mut("vpn").unwrap();
        let mut map: BTreeMap<String, String> = vpn["secrets"].clone().try_into().unwrap();
        map.remove(key).unwrap();
        vpn.insert("secrets".into(), map.into());
    } else if name == "wireguard.private-key" {
        secrets.0.get_mut("wireguard").unwrap().remove("private-key").unwrap();
    } else {
        let wireguard = secrets.0.get_mut("wireguard").unwrap();
        let mut list = to_peers(&wireguard["peers"]);
        list.iter_mut().for_each(|peer| drop(peer.remove("preshared-key")));
        wireguard.insert("peers".into(), peers(list));
    }
}

struct Mock {
    nm: NetworkManager,
    state: Shared,
    _server: Connection,
}

impl Mock {
    async fn new(stored: Settings) -> Self {
        let state = Arc::new(Mutex::new(State {
            stored,
            version: Some(7),
            active: false,
            writes: Vec::new(),
            secrets_error: None,
            hidden_secret: None,
            after_secrets: None,
            before_update: None,
            forgets: None,
        }));
        let (ours, theirs) = UnixStream::pair().unwrap();
        let server = connection::Builder::unix_stream(theirs)
            .server(Guid::generate())
            .p2p()
            .serve_at("/org/freedesktop/NetworkManager", Root(state.clone()))
            .serve_at("/org/freedesktop/NetworkManager/Settings", Service)
            .serve_at(PROFILE, Profile(state.clone()))
            .serve_at(ACTIVE, Active)
            .build();
        let client = connection::Builder::unix_stream(ours).p2p().build();
        let (server, client) = tokio::try_join!(server, client).unwrap();
        Mock { nm: NetworkManager::new(client), state, _server: server }
    }

    async fn open(&self) -> OpenProfile {
        self.nm.open(UUID).await.unwrap()
    }

    /// Saves and returns the names of everything that changed in the stored profile.
    async fn save(&self, edits: &[Edit]) -> (Result<Verification, SaveError>, BTreeSet<String>) {
        let opened = self.open().await;
        self.save_opened(&opened, edits).await
    }

    async fn save_opened(
        &self,
        opened: &OpenProfile,
        edits: &[Edit],
    ) -> (Result<Verification, SaveError>, BTreeSet<String>) {
        let before = self.stored();
        let result = self.nm.apply(opened, edits).await;
        (result, before.diff(&self.stored()))
    }

    fn stored(&self) -> Settings {
        self.state.lock().unwrap().stored.clone()
    }

    fn set(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.lock().unwrap());
    }

    fn writes(&self) -> Vec<u32> {
        self.state.lock().unwrap().writes.clone()
    }
}

// --- profiles ---

fn value<'a>(value: impl Into<Variant<'a>>) -> OwnedVariant {
    value.into().try_into_owned().unwrap()
}

fn strings(entries: &[(&str, &str)]) -> OwnedVariant {
    let map: BTreeMap<String, String> =
        entries.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    map.into()
}

fn peers(list: Vec<Section>) -> OwnedVariant {
    let mut array = Array::new(&"a{sv}".try_into().unwrap());
    for peer in list {
        array.append(Variant::from(OwnedVariant::from(peer))).unwrap();
    }
    value(array)
}

fn to_peers(value: &OwnedVariant) -> Vec<Section> {
    Vec::<Section>::try_from(value.clone()).unwrap()
}

fn settings(sections: Vec<(&str, Vec<(&str, OwnedVariant)>)>) -> Settings {
    let keys = |keys: Vec<(&str, OwnedVariant)>| {
        keys.into_iter().map(|(key, value)| (key.to_owned(), value)).collect()
    };
    Settings(sections.into_iter().map(|(name, k)| (name.to_owned(), keys(k))).collect())
}

fn connection_section(kind: &str) -> (&'static str, Vec<(&'static str, OwnedVariant)>) {
    ("connection", vec![("id", value("work")), ("uuid", value(UUID)), ("type", value(kind))])
}

fn openvpn() -> Settings {
    settings(vec![
        connection_section("vpn"),
        (
            "vpn",
            vec![
                ("service-type", value("org.freedesktop.NetworkManager.openvpn")),
                (
                    "data",
                    strings(&[
                        ("remote", "old.example.com"),
                        ("password-flags", "1"),
                        ("cert-pass-flags", "0"),
                        // Written by the editors even if no such password was ever set.
                        ("http-proxy-password-flags", "0"),
                        ("future-option", "x"),
                    ]),
                ),
                ("secrets", strings(&[("password", "hunter2"), ("cert-pass", "swordfish")])),
            ],
        ),
        (
            "ipv4",
            vec![("method", value("auto")), ("dns-data", value(vec!["10.0.0.1", "10.0.0.2"]))],
        ),
        ("proxy", vec![]),
        ("user", vec![("data", strings(&[("org.example.note", "keep me")]))]),
        (
            "a-section-from-the-future",
            vec![("bytes", value(vec![0u8, 255])), ("nested", value((1i64, "x", vec![true])))],
        ),
    ])
}

fn wireguard() -> Settings {
    let peer = |key: &str, psk: Option<&str>| {
        let mut peer = Section::from([
            ("public-key".into(), value(key)),
            ("allowed-ips".into(), value(vec!["10.0.0.0/8"])),
            ("endpoint".into(), value("wg.example.com:51820")),
            ("future-field".into(), value(3u64)),
        ]);
        if let Some(psk) = psk {
            peer.insert("preshared-key".into(), value(psk));
            peer.insert("preshared-key-flags".into(), value(0u32));
        }
        peer
    };
    settings(vec![
        connection_section("wireguard"),
        (
            "wireguard",
            vec![
                ("private-key", value("PRIVATE")),
                ("listen-port", value(51820u32)),
                ("peers", peers(vec![peer("AAA", Some("SHARED")), peer("BBB", None)])),
            ],
        ),
    ])
}

fn set_remote() -> Edit {
    Edit::SetVpnData { key: "remote".into(), value: "new.example.com".into() }
}

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| name.to_string()).collect()
}

// --- an edit changes one thing ---

#[tokio::test]
async fn openvpn_edit_changes_only_that_setting() {
    let mock = Mock::new(openvpn()).await;
    let (result, changed) = mock.save(&[set_remote()]).await;
    assert_eq!(result.unwrap(), Verification::Exact);
    assert_eq!(changed, names(&["vpn.data.remote"]));
}

#[tokio::test]
async fn wireguard_interface_edit_keeps_keys_and_peers() {
    let mock = Mock::new(wireguard()).await;
    let edit =
        Edit::Set { section: "wireguard".into(), key: "listen-port".into(), value: value(1u32) };
    let (result, changed) = mock.save(&[edit]).await;
    assert_eq!(result.unwrap(), Verification::Exact);
    assert_eq!(changed, names(&["wireguard.listen-port"]));
}

#[tokio::test]
async fn wireguard_peer_edit_keeps_preshared_keys_and_other_peers() {
    let mock = Mock::new(wireguard()).await;
    let edit = Edit::SetPeer {
        public_key: "BBB".into(),
        key: "endpoint".into(),
        value: value("new.example.com:1"),
    };
    let (result, changed) = mock.save(&[edit]).await;
    assert_eq!(result.unwrap(), Verification::Exact);
    assert_eq!(changed, names(&["wireguard.peers[BBB].endpoint"]));
}

#[tokio::test]
async fn one_secret_can_be_replaced_without_losing_the_other() {
    let mock = Mock::new(openvpn()).await;
    let edit = Edit::SetVpnSecret { key: "password".into(), value: "new".into() };
    let (result, changed) = mock.save(&[edit]).await;
    assert_eq!(result.unwrap(), Verification::Exact);
    assert_eq!(changed, names(&["vpn.secrets.password"]));
}

#[tokio::test]
async fn an_edit_wins_over_the_outdated_form_of_the_setting() {
    let mock = Mock::new(openvpn()).await;
    let new = value(vec!["9.9.9.9"]);
    let edit = Edit::Set { section: "ipv4".into(), key: "dns-data".into(), value: new.clone() };
    let (result, changed) = mock.save(&[edit]).await;
    assert_eq!(result.unwrap(), Verification::Exact);
    assert_eq!(changed, names(&["ipv4.dns-data"]));
    assert_eq!(mock.stored().get("ipv4", "dns-data"), Some(&new));
}

#[tokio::test]
async fn saving_works_on_networkmanager_without_version_ids() {
    let mock = Mock::new(openvpn()).await;
    mock.set(|state| state.version = None);
    let (result, changed) = mock.save(&[set_remote()]).await;
    assert_eq!(result.unwrap(), Verification::Exact);
    assert_eq!(changed, names(&["vpn.data.remote"]));
}

#[tokio::test]
async fn saving_never_starts_or_restarts_a_connection() {
    let mock = Mock::new(openvpn()).await;
    mock.save(&[set_remote()]).await.0.unwrap();
    mock.set(|state| state.active = true);
    mock.save(&[Edit::UnsetVpnData { key: "remote".into() }]).await.0.unwrap();
    assert_eq!(mock.writes(), [NO_REAPPLY | BLOCK_AUTOCONNECT, NO_REAPPLY]);
}

// --- when in doubt, nothing is written ---

#[tokio::test]
async fn a_change_by_another_program_is_a_conflict() {
    let mock = Mock::new(openvpn()).await;
    let opened = mock.open().await;
    mock.set(|state| state.other_program(rename));
    let (result, changed) = mock.save_opened(&opened, &[set_remote()]).await;
    let Err(SaveError::Conflict { changed: conflicting }) = result else { panic!("{result:?}") };
    assert_eq!(conflicting, ["connection.id"]);
    assert_eq!(changed, names(&[]));
}

#[tokio::test]
async fn activating_the_profile_meanwhile_is_not_a_conflict() {
    let mock = Mock::new(openvpn()).await;
    let opened = mock.open().await;
    mock.set(|state| {
        state.stored.0.get_mut("connection").unwrap().insert("timestamp".into(), value(1u64));
    });
    let (result, changed) = mock.save_opened(&opened, &[set_remote()]).await;
    assert_eq!(result.unwrap(), Verification::Exact);
    assert_eq!(changed, names(&["vpn.data.remote"]));
}

fn rename(profile: &mut Settings) {
    profile.0.get_mut("connection").unwrap().insert("id".into(), value("renamed"));
}

fn change_password(profile: &mut Settings) {
    let secrets = strings(&[("password", "theirs"), ("cert-pass", "swordfish")]);
    profile.0.get_mut("vpn").unwrap().insert("secrets".into(), secrets);
}

fn password(profile: &Settings) -> String {
    let secrets = profile.get("vpn", "secrets").unwrap().clone();
    BTreeMap::<String, String>::try_from(secrets).unwrap()["password"].clone()
}

#[tokio::test]
async fn a_password_changed_by_another_program_is_carried_over() {
    let mock = Mock::new(openvpn()).await;
    let opened = mock.open().await;
    mock.set(|state| state.other_program(change_password));
    let (result, _) = mock.save_opened(&opened, &[set_remote()]).await;
    assert_eq!(result.unwrap(), Verification::Exact);
    assert_eq!(password(&mock.stored()), "theirs");
}

#[tokio::test]
async fn a_password_changed_while_we_read_is_carried_over() {
    let mock = Mock::new(openvpn()).await;
    mock.set(|state| state.after_secrets = Some(change_password));
    let (result, _) = mock.save(&[set_remote()]).await;
    assert_eq!(result.unwrap(), Verification::Exact);
    assert_eq!(password(&mock.stored()), "theirs");
}

#[tokio::test]
async fn a_change_during_the_save_is_a_conflict() {
    for moment in ["after our read", "before our write"] {
        let mock = Mock::new(openvpn()).await;
        mock.set(|state| match moment {
            "after our read" => state.after_secrets = Some(rename),
            _ => state.before_update = Some(rename),
        });
        let (result, changed) = mock.save(&[set_remote()]).await;
        assert!(matches!(result, Err(SaveError::Conflict { .. })), "{moment}: {result:?}");
        assert_eq!(changed, names(&["connection.id"]), "{moment}");
        assert!(mock.writes().is_empty(), "{moment}");
    }
}

#[tokio::test]
async fn unreadable_secrets_stop_the_save() {
    let mock = Mock::new(openvpn()).await;
    mock.set(|state| state.secrets_error = Some(fdo::Error::Failed("no agents".into())));
    let (result, changed) = mock.save(&[set_remote()]).await;
    assert!(matches!(result, Err(SaveError::SecretsUnreadable(_))), "{result:?}");
    assert_eq!(changed, names(&[]));
}

#[tokio::test]
async fn a_silently_missing_secret_stops_the_save() {
    for (profile, secret) in [
        (openvpn(), "vpn.secrets.password"),
        (wireguard(), "wireguard.private-key"),
        (wireguard(), "wireguard.peers[AAA].preshared-key"),
    ] {
        let mock = Mock::new(profile).await;
        mock.set(|state| state.hidden_secret = Some(secret));
        let (result, changed) = mock.save(&[Edit::set_str("connection", "id", "x")]).await;
        let Err(SaveError::SecretsUnreadable(missing)) = result else { panic!("{result:?}") };
        assert_eq!(missing, secret);
        assert_eq!(changed, names(&[]));
    }
}

#[tokio::test]
async fn edits_that_would_replace_a_whole_collection_are_refused() {
    let mock = Mock::new(openvpn()).await;
    for (section, key) in
        [("vpn", "data"), ("vpn", "secrets"), ("wireguard", "peers"), ("ipv4", "addresses")]
    {
        let (result, _) = mock.save(&[Edit::set_str(section, key, "x")]).await;
        assert!(matches!(result, Err(SaveError::InvalidEdit(_))), "{result:?}");
    }
    assert!(mock.writes().is_empty());
}

#[tokio::test]
async fn other_connection_types_cannot_be_opened() {
    let mock = Mock::new(settings(vec![connection_section("802-11-wireless")])).await;
    let result = mock.nm.open(UUID).await;
    assert!(matches!(result, Err(SaveError::UnsupportedType(_))), "{result:?}");
    let result = mock.nm.open("another-uuid").await;
    assert!(matches!(result, Err(SaveError::NotFound)), "{result:?}");
}

// --- afterwards ---

#[tokio::test]
async fn a_loss_inside_the_daemon_is_reported() {
    let mock = Mock::new(openvpn()).await;
    mock.set(|state| state.forgets = Some("user"));
    let (result, _) = mock.save(&[set_remote()]).await;
    let lost = vec!["user".to_owned(), "user.data.org.example.note".to_owned()];
    assert_eq!(result.unwrap(), Verification::Differs(lost));
}

#[test]
fn debug_output_contains_no_values() {
    let edit = Edit::SetVpnSecret { key: "password".into(), value: "hunter2".into() };
    let output = format!("{:?} {:?} {:?}", openvpn(), wireguard(), edit);
    for secret in ["hunter2", "swordfish", "PRIVATE", "SHARED"] {
        assert!(!output.contains(secret), "{output}");
    }
}

// --- any profile ---

fn any_value() -> impl Strategy<Value = OwnedVariant> {
    prop_oneof![
        any::<bool>().prop_map(value),
        any::<u8>().prop_map(value),
        any::<i32>().prop_map(value),
        any::<u32>().prop_map(value),
        any::<i64>().prop_map(value),
        any::<u64>().prop_map(value),
        "[^\0]{0,12}".prop_map(value),
        prop::collection::vec(any::<u8>(), 0..5).prop_map(value),
        prop::collection::vec("[a-z]{0,5}", 0..4).prop_map(value),
        prop::collection::vec(any::<u32>(), 0..4).prop_map(value),
        prop::collection::btree_map("[a-z]{1,5}", "[a-z]{0,5}", 0..4).prop_map(OwnedVariant::from),
    ]
}

fn any_section() -> impl Strategy<Value = Section> {
    prop::collection::btree_map("x-[a-z-]{1,8}", any_value(), 0..5)
}

fn any_strings() -> impl Strategy<Value = BTreeMap<String, String>> {
    prop::collection::btree_map("[a-z:]{1,8}", "[^\0]{0,12}", 0..6)
}

/// A valid profile with random extra sections, keys, plugin options, secrets and peers.
fn any_profile() -> impl Strategy<Value = Settings> {
    let extra = prop::collection::btree_map("x-[a-z-]{1,8}", any_section(), 0..4);
    let peer = ("[A-Z]{3}", any_section(), prop::option::of("[a-z]{4}"));
    let vpn = (any_section(), any_strings(), any_strings());
    let wireguard = (any_section(), prop::collection::vec(peer, 0..4));
    (extra, any_section(), prop_oneof![vpn.prop_map(Ok), wireguard.prop_map(Err)]).prop_map(
        |(extra, connection, kind)| {
            let mut profile = settings(vec![connection_section(match kind {
                Ok(_) => "vpn",
                Err(_) => "wireguard",
            })]);
            profile.0.extend(extra);
            profile.0.get_mut("connection").unwrap().extend(connection);
            match kind {
                Ok((mut vpn, data, secrets)) => {
                    vpn.insert("data".into(), data.into());
                    vpn.insert("secrets".into(), secrets.into());
                    profile.0.insert("vpn".into(), vpn);
                }
                Err((mut wireguard, list)) => {
                    let list: BTreeMap<String, Section> = list
                        .into_iter()
                        .map(|(key, mut peer, psk)| {
                            peer.insert("public-key".into(), value(key.as_str()));
                            if let Some(psk) = psk {
                                peer.insert("preshared-key".into(), value(psk));
                                peer.insert("preshared-key-flags".into(), value(0u32));
                            }
                            (key, peer)
                        })
                        .collect();
                    wireguard.insert("private-key".into(), value("PRIVATE"));
                    wireguard.insert("peers".into(), peers(list.into_values().collect()));
                    profile.0.insert("wireguard".into(), wireguard);
                }
            }
            profile
        },
    )
}

proptest! {
    #[test]
    fn any_profile_survives_an_edit(profile in any_profile(), name in "[a-z ]{1,10}") {
        let mut expected = profile.clone();
        expected.0.get_mut("connection").unwrap().insert("id".into(), value(name.as_str()));

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (result, stored) = runtime.block_on(async {
            let mock = Mock::new(profile).await;
            let (result, _) = mock.save(&[Edit::set_str("connection", "id", &name)]).await;
            (result, mock.stored())
        });
        prop_assert_eq!(result.unwrap(), Verification::Exact);
        // Compared whole, not through `diff`, so a bug in `diff` cannot hide a loss.
        prop_assert!(stored == expected, "changed: {:?}", expected.diff(&stored));
    }
}
