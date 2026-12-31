//! The round-trip test against a real NetworkManager, on profiles made by other tools.
//!
//! These tests need a private daemon, so they are ignored by default:
//!
//! ```text
//! cargo test -p ferovpn-nm --test real_nm --no-run
//! sudo --preserve-env=PATH,HOME \
//!     FEROVPN_NM_PROFILES=crates/ferovpn-nm/tests/profiles scripts/with-private-nm.sh \
//!     cargo test -p ferovpn-nm --test real_nm -- --ignored --test-threads=1
//! ```

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferovpn_core::backend::{Action, Backend, Permission};
use ferovpn_core::openvpn::{Keeper, KeyFile, OvpnProfile, Password};
use ferovpn_core::profile::{
    Config, ConnState, Draft, Kind, Profile, ProfileChange, ProfileEntry, ProfileId,
};
use ferovpn_core::wireguard::{Secret, WgProfile};
use ferovpn_core::{Error, SaveError, Verification, conf, import};
use ferovpn_nm::{Edit, NetworkManager, Settings};
use futures_util::{FutureExt, StreamExt};
use zbus::wire::{ObjectPath, OwnedObjectPath, OwnedVariant, Variant};
use zbus::{Connection, interface};

const NM: &str = "org.freedesktop.NetworkManager";

const GNOME_OPENVPN: &str = "8309b0aa-1c0d-4ba7-9e6e-a9b59ed19461";
const GNOME_WIREGUARD: &str = "6ca74108-27a8-404a-81d4-7e7cba9da95f";
const KDE_OPENVPN: &str = "5de2e6ec-678b-42b6-b6b0-fa25b69555ee";
const KDE_WIREGUARD: &str = "78306634-7b2b-4e72-b5ca-a57696a6d998";
const HANDMADE: &str = "0f6b9c1e-3d0a-4a54-9f0e-6a3f1c2b7d10";

type Strings = BTreeMap<String, String>;

// --- a keyring that behaves like the GNOME one ---

/// Secrets by profile UUID.
#[derive(Clone, Default)]
struct Keyring(Arc<Mutex<BTreeMap<String, Strings>>>);

#[interface(name = "org.freedesktop.NetworkManager.SecretAgent")]
impl Keyring {
    fn get_secrets(
        &self,
        connection: Settings,
        _path: OwnedObjectPath,
        _setting_name: &str,
        _hints: Vec<String>,
        _flags: u32,
    ) -> Settings {
        // An agent that has nothing must say so with an empty answer. After a
        // `NoSecrets` error the daemon withholds the secrets it stores itself too.
        let secrets = self.0.lock().unwrap().get(&uuid(&connection)).cloned().unwrap_or_default();
        let vpn = BTreeMap::from([("secrets".to_owned(), OwnedVariant::from(secrets))]);
        Settings(BTreeMap::from([("vpn".to_owned(), vpn)]))
    }

    /// Like the GNOME agent, forgets what it had and stores only what it is given.
    fn save_secrets(&self, connection: Settings, _path: OwnedObjectPath) {
        let secrets = strings(&connection, "vpn", "secrets");
        let mut keyring = self.0.lock().unwrap();
        keyring.remove(&uuid(&connection));
        if !secrets.is_empty() {
            keyring.insert(uuid(&connection), secrets);
        }
    }

    fn delete_secrets(&self, connection: Settings, _path: OwnedObjectPath) {
        self.0.lock().unwrap().remove(&uuid(&connection));
    }

    fn cancel_get_secrets(&self, _path: OwnedObjectPath, _setting_name: &str) {}
}

fn uuid(connection: &Settings) -> String {
    connection.get_str("connection", "uuid").unwrap().to_owned()
}

fn strings(settings: &Settings, section: &str, key: &str) -> Strings {
    settings.get(section, key).map(|v| v.clone().try_into().unwrap()).unwrap_or_default()
}

// --- access to the daemon that does not go through the code under test ---

struct Daemon {
    bus: Connection,
    keyring: Keyring,
}

#[derive(Clone)]
struct Snapshot {
    settings: Settings,
    secrets: Settings,
    keyring: BTreeMap<String, Strings>,
}

impl Snapshot {
    fn changes(&self, after: &Snapshot) -> BTreeSet<String> {
        assert_eq!(self.keyring, after.keyring, "the keyring changed");
        let mut changes = self.settings.diff(&after.settings);
        changes.extend(self.secrets.diff(&after.secrets));
        changes
    }
}

impl Daemon {
    async fn start() -> Self {
        let bus = Connection::system().await.unwrap();
        let password = |p: &str| Strings::from([("password".to_owned(), p.to_owned())]);
        let keyring = Keyring::default();
        keyring.0.lock().unwrap().extend([
            (GNOME_OPENVPN.to_owned(), password("gnome-Agent-pw")),
            (KDE_OPENVPN.to_owned(), password("kde-Agent-pw")),
        ]);
        let path = "/org/freedesktop/NetworkManager/SecretAgent";
        bus.object_server().at(path, keyring.clone()).await.unwrap();
        let daemon = Self { bus, keyring };
        daemon.agent_manager("Register", &("ferovpn.test",)).await;
        daemon
    }

    async fn agent_manager<B: serde::Serialize + zbus::wire::DynamicType + Sync>(
        &self,
        method: &str,
        body: &B,
    ) {
        let path = "/org/freedesktop/NetworkManager/AgentManager";
        let interface = "org.freedesktop.NetworkManager.AgentManager";
        self.bus.call_method(Some(NM), path, Some(interface), method, body).await.unwrap();
    }

    fn nm(&self) -> NetworkManager {
        NetworkManager::new(self.bus.clone())
    }

    /// NetworkManager before 1.42 knows DNS servers in the old form only.
    async fn has_dns_data(&self) -> bool {
        let path = "/org/freedesktop/NetworkManager";
        let proxy = zbus::Proxy::new(&self.bus, NM, path, NM).await.unwrap();
        let version: String = proxy.get_property("Version").await.unwrap();
        let mut parts = version.split('.').map(|part| part.parse::<u32>().unwrap_or(0));
        (parts.next(), parts.next()) >= (Some(1), Some(42))
    }

    async fn path(&self, uuid: &str) -> OwnedObjectPath {
        let path = "/org/freedesktop/NetworkManager/Settings";
        let interface = "org.freedesktop.NetworkManager.Settings";
        let method = "GetConnectionByUuid";
        let reply = self.bus.call_method(Some(NM), path, Some(interface), method, &(uuid,)).await;
        reply.unwrap().body().deserialize().unwrap()
    }

    async fn call<B: serde::Serialize + zbus::wire::DynamicType + Sync>(
        &self,
        uuid: &str,
        method: &str,
        body: &B,
    ) -> zbus::Message {
        let interface = "org.freedesktop.NetworkManager.Settings.Connection";
        let path = self.path(uuid).await;
        self.bus.call_method(Some(NM), path, Some(interface), method, body).await.unwrap()
    }

    async fn snapshot(&self, uuid: &str) -> Snapshot {
        // Updates reach the agent after the caller has its answer.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let settings: Settings =
            self.call(uuid, "GetSettings", &()).await.body().deserialize().unwrap();
        let section = settings.get_str("connection", "type").unwrap().to_owned();
        let secrets =
            self.call(uuid, "GetSecrets", &(section,)).await.body().deserialize().unwrap();
        Snapshot { settings, secrets, keyring: self.keyring.0.lock().unwrap().clone() }
    }

    /// Makes one edit with FeroVPN and checks what changed in the daemon.
    async fn check(&self, uuid: &str, edit: Edit, expected: &[&str]) {
        let nm = self.nm();
        let before = self.snapshot(uuid).await;
        let opened = nm.open(uuid).await.unwrap();
        let result = nm.apply(&opened, std::slice::from_ref(&edit)).await;
        let changes = before.changes(&self.snapshot(uuid).await);

        let expected: BTreeSet<_> = expected.iter().map(|name| name.to_string()).collect();
        match result.unwrap() {
            Verification::Exact => assert_eq!(changes, expected, "{edit:?}"),
            // The daemon lost something by itself. Then FeroVPN must have noticed.
            Verification::Differs(reported) => {
                let lost: BTreeSet<_> = changes.difference(&expected).cloned().collect();
                assert_eq!(lost, BTreeSet::from_iter(reported.clone()), "{edit:?}");
                println!("{edit:?}: this NetworkManager itself changed {reported:?}");
                assert_eq!(uuid, HANDMADE, "GNOME and KDE profiles must survive exactly");
            }
            other => panic!("{other:?}"),
        }
    }
}

fn set<'a>(section: &str, key: &str, value: impl Into<Variant<'a>>) -> Edit {
    let value = value.into().try_into_owned().unwrap();
    Edit::Set { section: section.into(), key: key.into(), value }
}

fn vpn_data(key: &str, value: &str) -> Edit {
    Edit::SetVpnData { key: key.into(), value: value.into() }
}

fn addresses(address: &str, prefix: u32) -> OwnedVariant {
    let address = BTreeMap::from([
        ("address".to_owned(), OwnedVariant::try_from(Variant::from(address)).unwrap()),
        ("prefix".to_owned(), OwnedVariant::try_from(Variant::from(prefix)).unwrap()),
    ]);
    Variant::from(vec![address]).try_into_owned().unwrap()
}

// --- the tests ---

async fn check_openvpn(uuid: &str) {
    let daemon = Daemon::start().await;
    let before = daemon.snapshot(uuid).await;
    let secrets = strings(&before.secrets, "vpn", "secrets");
    assert_eq!(secrets.keys().collect::<Vec<_>>(), ["cert-pass", "password"]);

    daemon.check(uuid, vpn_data("remote", "new.example.com"), &["vpn.data.remote"]).await;
    daemon.check(uuid, vpn_data("mssfix", "1300"), &["vpn.data.mssfix"]).await;
    daemon.check(uuid, Edit::UnsetVpnData { key: "mssfix".into() }, &["vpn.data.mssfix"]).await;
    daemon.check(uuid, set("connection", "id", "renamed"), &["connection.id"]).await;
    if daemon.has_dns_data().await {
        let expected = ["ipv4.dns", "ipv4.dns-data"];
        daemon.check(uuid, set("ipv4", "dns-data", vec!["9.9.9.9"]), &expected).await;
    } else {
        daemon.check(uuid, set("ipv4", "dns", vec![0x09090909u32]), &["ipv4.dns"]).await;
    }
    let secret = Edit::SetVpnSecret { key: "cert-pass".into(), value: "changed".into() };
    daemon.check(uuid, secret, &["vpn.secrets.cert-pass"]).await;
}

async fn check_wireguard(uuid: &str, peer: &str) {
    let daemon = Daemon::start().await;
    let field = |key: &str| format!("wireguard.peers[{peer}].{key}");
    let endpoint = Edit::SetPeer {
        public_key: peer.into(),
        key: "endpoint".into(),
        value: Variant::from("new.example.com:1").try_into_owned().unwrap(),
    };
    daemon.check(uuid, endpoint, &[&field("endpoint")]).await;
    let keepalive = Edit::UnsetPeer { public_key: peer.into(), key: "persistent-keepalive".into() };
    let before = daemon.snapshot(uuid).await;
    let had_keepalive = Settings::default().diff(&before.settings);
    let expected = field("persistent-keepalive");
    let expected = had_keepalive.contains(&expected).then_some(expected.as_str());
    daemon.check(uuid, keepalive, expected.as_slice()).await;
    daemon.check(uuid, set("wireguard", "mtu", 1300u32), &["wireguard.mtu"]).await;
    daemon
        .check(
            uuid,
            set("ipv4", "address-data", addresses("10.99.0.5", 16)),
            &["ipv4.address-data", "ipv4.addresses"],
        )
        .await;
    // The outdated address form holds the gateway too, so it changes along with it.
    let expected = ["ipv4.gateway", "ipv4.addresses"];
    daemon.check(uuid, set("ipv4", "gateway", "10.99.0.1"), &expected).await;
}

#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn gnome_openvpn() {
    check_openvpn(GNOME_OPENVPN).await;
}

#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn kde_openvpn() {
    check_openvpn(KDE_OPENVPN).await;
}

#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn gnome_wireguard() {
    check_wireguard(GNOME_WIREGUARD, "kfyaOhgr8EVrkwvLlTuQgHITHieKfM5mPrtxLW4anW0=").await;
}

#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn kde_wireguard() {
    check_wireguard(KDE_WIREGUARD, "bHDJCW8pdb+bw4/cVE6+Mu4lQVDPrUYHh2JLTkc7V2A=").await;
}

#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn handmade_openconnect() {
    let daemon = Daemon::start().await;
    let before = daemon.snapshot(HANDMADE).await;
    assert_eq!(strings(&before.secrets, "vpn", "secrets").len(), 2);
    assert!(strings(&before.settings, "vpn", "data").contains_key("a-key-from-the-future"));

    daemon.check(HANDMADE, vpn_data("gateway", "new.example.com"), &["vpn.data.gateway"]).await;

    // This profile never becomes the default route, so NetworkManager drops the
    // gateway without an error. FeroVPN must not claim that it was saved.
    let nm = daemon.nm();
    let opened = nm.open(HANDMADE).await.unwrap();
    let result = nm.apply(&opened, &[set("ipv4", "gateway", "10.40.0.254")]).await.unwrap();
    assert_eq!(result, Verification::Differs(vec!["ipv4.gateway".into()]));
}

/// Shows that the tests can fail: writing `GetSettings` back unchanged, plus the one
/// secret being edited, loses the other secret in the daemon and in the keyring.
#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn zz_a_careless_update_does_lose_secrets() {
    let daemon = Daemon::start().await;
    let before = daemon.snapshot(KDE_OPENVPN).await;
    let mut settings = before.settings.clone();
    let secrets = Strings::from([("cert-pass".to_owned(), "changed".to_owned())]);
    settings.0.get_mut("vpn").unwrap().insert("secrets".into(), secrets.into());

    let args = HashMap::<String, OwnedVariant>::new();
    daemon.call(KDE_OPENVPN, "Update2", &(settings, 0u32, args)).await;

    let after = daemon.snapshot(KDE_OPENVPN).await;
    assert_eq!(before.keyring[KDE_OPENVPN].len(), 1);
    assert!(!after.keyring.contains_key(KDE_OPENVPN), "the keyring kept the password");
    assert!(!strings(&after.secrets, "vpn", "secrets").contains_key("password"));
}

#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn without_the_keyring_nothing_is_written() {
    let daemon = Daemon::start().await;
    let before = daemon.snapshot(GNOME_OPENVPN).await;
    daemon.agent_manager("Unregister", &()).await;

    let nm = daemon.nm();
    let opened = nm.open(GNOME_OPENVPN).await.unwrap();
    let result = nm.apply(&opened, &[vpn_data("remote", "x")]).await;
    let Err(SaveError::SecretsUnreadable(missing)) = result else { panic!("{result:?}") };
    assert_eq!(missing, "vpn.secrets.password");

    daemon.agent_manager("Register", &("ferovpn.test",)).await;
    assert_eq!(before.changes(&daemon.snapshot(GNOME_OPENVPN).await), BTreeSet::new());
}

/// Saving must neither bring a profile up nor restart one that is up.
#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn saving_does_not_start_or_restart_a_tunnel() {
    let nmcli = |args: &[&str]| {
        let output = Command::new("nmcli").args(args).output().unwrap();
        (output.status.success(), String::from_utf8(output.stdout).unwrap())
    };
    let index = || std::fs::read_to_string("/sys/class/net/wggnome/ifindex").ok();
    let daemon = Daemon::start().await;
    daemon.check(GNOME_WIREGUARD, set("connection", "autoconnect", false), &[]).await;

    if !nmcli(&["connection", "up", GNOME_WIREGUARD]).0 {
        assert!(!Path::new("/sys/module/wireguard").exists(), "the tunnel did not come up");
        println!("SKIPPED: this kernel has no WireGuard");
        return;
    }
    let state = || nmcli(&["-g", "GENERAL.STATE", "connection", "show", GNOME_WIREGUARD]).1;
    let first = index();
    assert!(state().contains("activated"));

    let autoconnect = ["connection.autoconnect"];
    daemon.check(GNOME_WIREGUARD, set("connection", "autoconnect", true), &autoconnect).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(index(), first, "saving restarted the tunnel");

    assert!(nmcli(&["connection", "down", GNOME_WIREGUARD]).0);
    daemon.check(GNOME_WIREGUARD, set("wireguard", "mtu", 1290u32), &["wireguard.mtu"]).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(state().trim(), "", "saving started the tunnel");
}

// --- the backend that the interfaces use ---

const CONF: &str = "[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.77.0.2/24, fd77::2/64
DNS = 10.77.0.1, fd77::1, corp.example
ListenPort = 51999
MTU = 1300
FwMark = 7
Table = off
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey = 2HSe6pWWxEISzELf/W4cEXzcCNSpiGkIEEq+96rN5mg=
AllowedIPs = 10.77.0.0/24, fd77::/64
Endpoint = 192.0.2.1:51820
PersistentKeepalive = 15
[Peer]
PublicKey = TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=
AllowedIPs = 10.78.0.0/24
";

fn wireguard(draft: &mut Draft) -> &mut WgProfile {
    let Config::WireGuard(profile) = &mut draft.config else { panic!("another type") };
    profile
}

fn openvpn(draft: &mut Draft) -> &mut OvpnProfile {
    let Config::OpenVpn(profile) = &mut draft.config else { panic!("another type") };
    profile
}

/// Older plugins do not know every setting. Those are left out, and reported.
fn unsupported(verification: &Verification) -> Vec<String> {
    let names = match verification {
        Verification::Exact => Vec::new(),
        Verification::Differs(names) => names.clone(),
        Verification::Unavailable(reason) => panic!("{reason}"),
    };
    assert!(names.iter().all(|name| name == "vpn.data.data-ciphers"), "{names:?}");
    names
}

#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn an_openvpn_file_becomes_a_profile() {
    let daemon = Daemon::start().await;
    let nm = daemon.nm();
    let text = include_str!("../../ferovpn-core/testdata/office.ovpn");
    let import = import::parse(text, "office", None, None);
    let mut draft = import.draft;
    openvpn(&mut draft).user = "jdoe".into();
    let saved = nm.save(&ProfileChange::Create(draft.clone())).await.unwrap();
    let left_out = unsupported(&saved.verification);

    // The keys are in files that only the user can read, and NetworkManager has the paths.
    let original = nm.read(&saved.id).await.unwrap();
    let mut stored = original.draft().unwrap();
    let (new, old) = (openvpn(&mut stored), openvpn(&mut draft));
    let folder = std::env::home_dir().unwrap().join(".cert/ferovpn").join(&saved.id.0);
    for (new, old) in new.files_mut().zip(old.files_mut()) {
        use std::os::unix::fs::PermissionsExt;
        let KeyFile::Path(path) = &*new else { panic!("{new:?}") };
        let KeyFile::Inline { content, .. } = &*old else { panic!("{old:?}") };
        assert!(path.starts_with(&folder), "{path:?}");
        assert_eq!(std::fs::read(path).unwrap(), **content);
        assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        *old = new.clone();
    }
    // These exist only while importing.
    old.routes.clear();
    old.options.clear();
    if !left_out.is_empty() {
        old.data_ciphers.clear();
    }
    assert_eq!(new, old);

    // A stored password, another gateway, and back to being asked.
    let update = |original: &ProfileEntry, draft: &Draft| ProfileChange::Update {
        original: Box::new(original.clone()),
        draft: draft.clone(),
    };
    let before = daemon.snapshot(&saved.id.0).await;
    let profile = openvpn(&mut stored);
    profile.code = None;
    profile.password = Password::Stored("hunter2".to_owned().into());
    profile.gateways.truncate(1);
    let change = update(&original, &stored);
    assert_eq!(nm.save(&change).await.unwrap().verification, Verification::Exact);
    let after = daemon.snapshot(&saved.id.0).await;
    let names = ["no-secret", "password-flags", "remote"].map(|name| format!("vpn.data.{name}"));
    let mut expected = BTreeSet::from(names);
    expected.insert("vpn.secrets.password".to_owned());
    assert_eq!(before.changes(&after), expected);

    let original = nm.read(&saved.id).await.unwrap();
    assert_eq!(original.draft().unwrap(), stored);
    openvpn(&mut stored).password = Password::Ask;
    let change = update(&original, &stored);
    assert_eq!(nm.save(&change).await.unwrap().verification, Verification::Exact);
    let after = daemon.snapshot(&saved.id.0).await;
    assert_eq!(strings(&after.secrets, "vpn", "secrets"), Strings::new());

    nm.delete(&saved.id).await.unwrap();
    assert!(!folder.exists());
}

/// Otherwise any program on the bus could make FeroVPN ask for a password.
#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn only_networkmanager_can_ask_for_passwords() {
    let own = Connection::system().await.unwrap();
    let name = own.unique_name().unwrap().to_owned();
    let mut requests = NetworkManager::new(own).secret_requests(None).await.unwrap();

    let stranger = Connection::system().await.unwrap();
    let section = |entries: &[(&str, &str)]| -> HashMap<String, Variant<'static>> {
        let owned = entries.iter().map(|(k, v)| (k.to_string(), Variant::from(v.to_string())));
        owned.collect()
    };
    let connection = HashMap::from([
        ("connection", section(&[("uuid", GNOME_OPENVPN), ("id", "office")])),
        ("vpn", section(&[("service-type", "org.freedesktop.NetworkManager.openvpn")])),
    ]);
    let hints = ["password"];
    let body = (connection, ObjectPath::try_from("/x").unwrap(), "vpn", &hints[..], 1u32);
    let interface = "org.freedesktop.NetworkManager.SecretAgent";
    let path = "/org/freedesktop/NetworkManager/SecretAgent";
    let result = stranger.call_method(Some(&name), path, Some(interface), "GetSecrets", &body);
    let error = result.await.unwrap_err().to_string();
    assert!(error.contains("NotAuthorized"), "{error}");
    assert!(requests.next().now_or_never().is_none());
}

/// A keyring stays the keyring's, unless the user types a password here.
#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn openvpn_profiles_of_other_programs_keep_their_keyring() {
    let daemon = Daemon::start().await;
    let nm = daemon.nm();
    for uuid in [GNOME_OPENVPN, KDE_OPENVPN] {
        let id = ProfileId(uuid.to_owned());
        let original = nm.read(&id).await.unwrap();
        let old = original.draft().unwrap();
        let mut new = old.clone();
        assert_eq!(openvpn(&mut new).password, Password::Kept(Keeper::Keyring));
        openvpn(&mut new).mtu = Some(1390);
        let before = daemon.snapshot(uuid).await;
        for (draft, changes) in [(new, &["vpn.data.tunnel-mtu"][..]), (old, &[])] {
            let original = Box::new(nm.read(&id).await.unwrap());
            let saved = nm.save(&ProfileChange::Update { original, draft }).await.unwrap();
            assert_eq!(saved.verification, Verification::Exact);
            // This also compares the keyring.
            let expected = changes.iter().map(ToString::to_string).collect();
            assert_eq!(before.changes(&daemon.snapshot(uuid).await), expected);
        }
    }
}

#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn a_profile_can_be_created_edited_and_deleted() {
    let nm = Daemon::start().await.nm();
    let draft = conf::parse(CONF, "wgnew").draft;
    let saved = nm.save(&ProfileChange::Create(draft.clone())).await.unwrap();
    assert_eq!(saved.verification, Verification::Exact);

    // Creating did not connect.
    assert!(!nm.statuses().await.unwrap().contains_key(&saved.id));

    let original = nm.read(&saved.id).await.unwrap();
    let mut read = original.draft().unwrap();
    wireguard(&mut read).peers.iter_mut().for_each(|peer| peer.stored_as = None);
    assert_eq!(read, draft);

    // One peer goes, one gets another key, one is new, and IPv4 is given up.
    let mut wanted = original.draft().unwrap();
    wanted.name = "renamed".into();
    wanted.autoconnect = true;
    let wireguard = wireguard(&mut wanted);
    wireguard.addresses.retain(|net| net.addr().is_ipv6());
    wireguard.dns.retain(|server| server.address().is_ipv6());
    wireguard.routes = true;
    wireguard.mtu = None;
    let mut new = wireguard.peers.remove(1);
    let removed_key = new.public_key.unwrap();
    new.stored_as = None;
    new.public_key = wireguard.peers[0].public_key;
    wireguard.peers[0].public_key = Some(removed_key);
    wireguard.peers.push(new);

    let change =
        ProfileChange::Update { original: Box::new(original.clone()), draft: wanted.clone() };
    assert_eq!(nm.save(&change).await.unwrap().verification, Verification::Exact);
    let mut stored = nm.read(&saved.id).await.unwrap().draft().unwrap();
    let preshared = |draft: &Draft| {
        let peers = &draft.config.wireguard().unwrap().peers;
        peers.iter().map(|p| p.preshared_key.known().is_some()).collect::<Vec<_>>()
    };
    assert_eq!(preshared(&stored), [true, false]);
    for draft in [&mut stored, &mut wanted] {
        self::wireguard(draft).peers.iter_mut().for_each(|peer| peer.stored_as = None);
    }
    assert_eq!(stored, wanted);

    // The first version is outdated now.
    let result = nm.save(&change).await;
    assert!(matches!(result, Err(Error::Profile(SaveError::Conflict { .. }))), "{result:?}");

    nm.delete(&saved.id).await.unwrap();
    for result in [nm.read(&saved.id).await.map(drop), nm.up(&saved.id).await] {
        assert!(matches!(result, Err(Error::Profile(SaveError::NotFound))), "{result:?}");
    }
}

#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn all_profiles_are_listed_without_their_secrets() {
    let nm = Daemon::start().await.nm();
    let list = nm.list().await.unwrap();
    let kind = |uuid: &str| list.iter().find(|entry| entry.id.0 == uuid).unwrap().kind();
    assert_eq!(kind(GNOME_OPENVPN), Kind::OpenVpn);
    assert_eq!(kind(HANDMADE), Kind::OpenConnect);
    assert_eq!(kind(KDE_WIREGUARD), Kind::WireGuard);
    assert_eq!(list.len(), 5, "only VPNs belong in the list");
    for entry in &list {
        assert_eq!(entry.problem, None, "{}", entry.name);
        if let Profile::WireGuard(wireguard) = &entry.profile {
            assert_eq!(wireguard.private_key, Secret::Hidden);
            assert_eq!(wireguard.peers[0].preshared_key, Secret::Hidden);
        }
    }
    assert_eq!(nm.permission(Action::Modify).await.unwrap(), Permission::Granted);
    nm.local_networks().await.unwrap();
}

/// The interface does not look at the changes while polkit asks for a password.
#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn unread_changes_do_not_block_other_calls() {
    let nm = Daemon::start().await.nm();
    let mut changes = nm.changes().await.unwrap();
    let draft = conf::parse(CONF, "wgmany").draft;
    let many_changes = async {
        for _ in 0..40 {
            let saved = nm.save(&ProfileChange::Create(draft.clone())).await.unwrap();
            nm.delete(&saved.id).await.unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(30), many_changes).await.expect("the bus is blocked");
    changes.next().await.expect("a change was announced");
}

#[tokio::test]
#[ignore = "needs a private NetworkManager"]
async fn a_tunnel_goes_up_and_down() {
    let nm = Daemon::start().await.nm();
    let mut changes = nm.changes().await.unwrap();
    let id = ProfileId(GNOME_WIREGUARD.to_owned());
    if let Err(e) = nm.up(&id).await {
        assert!(matches!(e, Error::ConnectFailed(_)), "{e:?}");
        assert!(!Path::new("/sys/module/wireguard").exists(), "{e}");
        println!("SKIPPED: this kernel has no WireGuard");
        return;
    }
    let event = changes.next();
    tokio::time::timeout(Duration::from_secs(1), event).await.expect("a change was announced");

    let status = nm.statuses().await.unwrap().remove(&id).unwrap();
    assert_eq!(status.state, ConnState::Up);
    assert_eq!(status.interface.as_deref(), Some("wggnome"));
    // The link-local IPv6 address can be there too.
    let address = "10.20.0.2".parse::<std::net::IpAddr>().unwrap();
    assert!(status.addresses.contains(&address), "{:?}", status.addresses);
    assert!(status.traffic.is_some());
    // The tunnel's own network is not a local one.
    let local = nm.local_networks().await.unwrap();
    assert!(local.iter().all(|network| network.interface != "wggnome"));

    nm.up(&id).await.unwrap();
    nm.down(&id).await.unwrap();
    assert!(!nm.statuses().await.unwrap().contains_key(&id));
    nm.down(&id).await.unwrap();
}
