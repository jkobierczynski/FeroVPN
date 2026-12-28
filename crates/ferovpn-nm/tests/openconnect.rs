//! OpenConnect logins from the first form to traffic in the tunnel.
//!
//! They need throwaway gateways and a private NetworkManager, so without arguments
//! this program does nothing. It does not use libtest, because OpenConnect has to be
//! able to start it as the "browser":
//!
//! ```text
//! cargo test -p ferovpn-nm --test openconnect --no-run
//! sudo scripts/with-private-nm.sh scripts/with-openconnect-gateway.sh \
//!     target/debug/deps/openconnect-... all
//! ```

use std::collections::BTreeMap;
use std::io::Read;
use std::net::Ipv6Addr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use ferovpn_nm::openconnect::{
    self, CallbackError, ConnectError, Gateway, Login, LoginError, Question, Session, Step,
};
use ferovpn_nm::{NetworkManager, Settings};
use zbus::interface;
use zbus::wire::{ObjectPath, OwnedObjectPath, OwnedVariant};

const PASSWORD: &str = "alice-pässwörd";
/// All four of these, or NetworkManager may write the session to disk.
const FLAGS: &str = "cookie-flags=2,gateway-flags=2,gwcert-flags=2,resolve-flags=2";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set; see the top of this file"))
}

fn run(program: &str, arguments: &[&str]) -> (bool, String) {
    let output = Command::new(program).args(arguments).output().unwrap();
    let text = [output.stdout, output.stderr].concat();
    (output.status.success(), String::from_utf8(text).unwrap())
}

fn gateway(host: &str) -> Gateway {
    Gateway {
        address: format!("https://{host}"),
        protocol: "anyconnect".into(),
        ca: Some(env("FEROVPN_GATEWAY_CA").into()),
        fingerprint: None,
    }
}

async fn start(gateway: &Gateway) -> Login {
    Login::start(gateway, &std::env::current_exe().unwrap()).await.unwrap()
}

async fn next(login: &mut Login) -> Result<Step, LoginError> {
    tokio::time::timeout(Duration::from_secs(20), login.next()).await.expect("the login hangs")
}

async fn question(login: &mut Login) -> Question {
    match next(login).await.unwrap() {
        Step::Ask(question) => question,
        other => panic!("expected a question, got {other:?}"),
    }
}

async fn done(login: &mut Login) -> Session {
    match next(login).await.unwrap() {
        Step::Done(session) => session,
        other => panic!("expected the end of the login, got {other:?}"),
    }
}

/// Answers everything up to the password.
async fn identify(login: &mut Login) {
    let group = question(login).await;
    assert_eq!((group.label.as_str(), group.secret), ("Group", false));
    assert_eq!(group.choices, ["office", "lab"]);
    login.answer("office").unwrap();

    let user = question(login).await;
    assert_eq!((user.label.as_str(), user.secret), ("Username", false));
    login.answer("alice").unwrap();
}

async fn password_login() -> Session {
    let mut login = start(&gateway("vpn.test")).await;
    identify(&mut login).await;
    assert!(question(&mut login).await.secret);
    login.answer(PASSWORD).unwrap();
    done(&mut login).await
}

/// A profile that is removed again, also after a failure.
struct Profile(String);

impl Profile {
    fn new(host: &str, flags: &str) -> Self {
        let data = format!("gateway={host},protocol=anyconnect,{flags}");
        let name = format!("test-{host}");
        let add = ["connection", "add", "type", "vpn", "con-name", &name];
        let vpn = ["vpn-type", "openconnect", "vpn.data", &data];
        let (added, output) = run("nmcli", &[&add[..], &vpn].concat());
        assert!(added, "{output}");
        let uuid = output.split_once('(').unwrap().1.split_once(')').unwrap().0;
        Self(uuid.to_owned())
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        run("nmcli", &["connection", "delete", &self.0]);
    }
}

/// Whether NetworkManager has written this anywhere. Asking the daemon is not enough,
/// because since 1.58 it also shows what it only remembers.
fn on_disk(text: &str) -> bool {
    let mut grep = Command::new("grep");
    let places = ["/etc/NetworkManager", "/etc/netplan", "/run/NetworkManager"];
    let places = places.iter().filter(|place| Path::new(place).exists());
    let status = grep.args(["-rqF", "--", text]).args(places).status().unwrap();
    assert!(matches!(status.code(), Some(0 | 1)), "cannot read NetworkManager's files");
    status.success()
}

/// Kills the program when the test ends.
struct Background(Child);

impl Drop for Background {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn reachable(address: &str) -> bool {
    run("ping", &["-c1", "-W1", address]).0
}

/// Connects, checks that traffic passes, and that the session was not kept.
async fn check_tunnel(host: &str, address: &str, session: Session) {
    assert!(!reachable(address), "{address} must need a tunnel");
    let profile = Profile::new(host, FLAGS);
    let nm = NetworkManager::system().await.unwrap();
    nm.connect(&profile.0, session).await.unwrap();
    assert!(reachable(address), "no traffic through the tunnel");
    assert!(!on_disk("webvpn") && !on_disk("pin-sha256"), "the session was stored");
    assert!(run("nmcli", &["connection", "down", &profile.0]).0);
    assert!(!reachable(address));
}

// --- passwords and codes ---

async fn password() {
    // Stands in for the desktop's agent. It would ask the user again, and wait.
    let mut other = Command::new("nmcli");
    other.args(["agent", "secret"]).stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut other = Background(other.spawn().unwrap());
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut login = start(&gateway("vpn.test")).await;
    identify(&mut login).await;
    assert!(question(&mut login).await.secret);
    login.answer("wrong").unwrap();
    let again = question(&mut login).await;
    assert!(again.secret);
    assert!(again.messages.iter().any(|m| m.contains("failed")), "{again:?}");

    // ocserv 1.2 refuses the right password too after a wrong one, so start again.
    let session = password_login().await;
    assert_eq!(session.gateway(), "https://vpn.test/");
    check_tunnel("vpn.test", "10.77.0.1", session).await;

    other.0.kill().unwrap();
    let mut asked = String::new();
    other.0.stdout.take().unwrap().read_to_string(&mut asked).unwrap();
    assert!(!asked.contains("test-vpn.test"), "the other agent was asked: {asked}");
}

async fn one_time_code() {
    let mut login = start(&gateway("otp.test")).await;
    identify(&mut login).await;
    question(&mut login).await;
    login.answer(PASSWORD).unwrap();
    let code = question(&mut login).await;
    assert!(code.secret);
    assert!(code.messages.iter().any(|m| m.contains("OTP")), "{code:?}");
    let (_, code) = run("oathtool", &["--totp", &env("FEROVPN_GATEWAY_OTP_KEY")]);
    login.answer(code.trim()).unwrap();
    let session = done(&mut login).await;
    check_tunnel("otp.test", "10.78.0.1", session).await;
}

async fn certificate() {
    let mut unknown = Gateway { ca: None, ..gateway("vpn.test") };
    let result = next(&mut start(&unknown).await).await;
    let Err(LoginError::UntrustedCertificate { fingerprint, reason }) = result else {
        panic!("{result:?}")
    };
    assert!(fingerprint.starts_with("pin-sha256:") && !reason.is_empty(), "{reason}");

    // The user compared it and accepts.
    unknown.fingerprint = Some(fingerprint.clone());
    question(&mut start(&unknown).await).await;

    let other = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    unknown.fingerprint = Some(other.into());
    let result = next(&mut start(&unknown).await).await;
    let Err(LoginError::CertificateChanged { fingerprint: found }) = result else {
        panic!("{result:?}")
    };
    assert_eq!(found, fingerprint);
}

/// From NMActiveConnectionStateReason.
const SERVICE_STOPPED: u32 = 4;

async fn rejected_session() {
    let good = password_login().await;
    let (address, fingerprint) = (good.gateway(), good.fingerprint());
    let session = |address: &str| {
        let output =
            format!("COOKIE='webvpn=AAAA'\nCONNECT_URL='{address}'\nFINGERPRINT='{fingerprint}'");
        Session::parse(&output).unwrap()
    };
    let nm = NetworkManager::system().await.unwrap();
    let profile = Profile::new("sso.test", FLAGS);
    // The plugin sometimes exits before its reason is sent. NetworkManager then only says
    // that the service stopped.
    let mut result = nm.connect(&profile.0, session("https://sso.test/")).await;
    for _ in 0..9 {
        let Err(ConnectError::Failed(SERVICE_STOPPED)) = result else { break };
        result = nm.connect(&profile.0, session("https://sso.test/")).await;
    }
    assert!(matches!(result, Err(ConnectError::SessionRejected)), "{result:?}");
    // ocserv answers 503 instead of 401, which looks like any other failure.
    let result = nm.connect(&profile.0, session(address)).await;
    assert!(matches!(result, Err(ConnectError::Failed(_))), "{result:?}");
}

/// An agent that does not look at the flags.
struct CarelessAgent;

#[interface(name = "org.freedesktop.NetworkManager.SecretAgent")]
impl CarelessAgent {
    fn get_secrets(
        &self,
        _connection: Settings,
        _path: OwnedObjectPath,
        _setting_name: &str,
        _hints: Vec<String>,
        _flags: u32,
    ) -> Settings {
        let secrets = [
            ("cookie", "webvpn"),
            ("gateway", "https://vpn.test/"),
            ("gwcert", "pin-sha256"),
            ("resolve", "vpn.test:192.0.2.99"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let secrets = OwnedVariant::from(BTreeMap::from(secrets));
        Settings([("vpn".into(), [("secrets".into(), secrets)].into())].into())
    }
}

/// Without the flags NetworkManager may store the session, so FeroVPN must not connect.
async fn session_stays_off_the_disk() {
    let profile = Profile::new("vpn.test", "cookie-flags=2");
    let nm = NetworkManager::system().await.unwrap();
    let result = nm.connect(&profile.0, password_login().await).await;
    let Err(ConnectError::WouldStoreSession(names)) = result else { panic!("{result:?}") };
    assert_eq!(names, ["gateway-flags", "gwcert-flags", "resolve-flags"]);

    // What happens when another program connects it:
    let bus = zbus::Connection::system().await.unwrap();
    let agent_path = "/org/freedesktop/NetworkManager/SecretAgent";
    bus.object_server().at(agent_path, CarelessAgent).await.unwrap();
    let call = async |path: &str, interface: &str, method: &str, body: &str| {
        let (root, name) = ("/org/freedesktop/NetworkManager", "org.freedesktop.NetworkManager");
        let (path, interface) = (format!("{root}{path}"), format!("{name}{interface}"));
        bus.call_method(Some(name), path, Some(interface), method, &(body,)).await.unwrap()
    };
    call("/AgentManager", ".AgentManager", "Register", "careless").await;
    let reply = call("/Settings", ".Settings", "GetConnectionByUuid", &profile.0).await;
    let path: OwnedObjectPath = reply.body().deserialize().unwrap();
    let root = ObjectPath::try_from("/").unwrap();
    let name = "org.freedesktop.NetworkManager";
    let body = (path, &root, &root);
    bus.call_method(
        Some(name),
        "/org/freedesktop/NetworkManager",
        Some(name),
        "ActivateConnection",
        &body,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    // NetworkManager 1.36 to 1.52 stored the fingerprint here, 1.58 on Fedora did not.
    for (name, value) in [("fingerprint", "pin-sha256"), ("address", "192.0.2.99")] {
        println!("    unprotected {name} stored: {}", on_disk(value));
    }
    assert!(!on_disk("webvpn"), "NetworkManager stored a protected secret");
}

// --- single sign-on ---

async fn login_address(login: &mut Login) -> String {
    match next(login).await.unwrap() {
        Step::OpenBrowser(url) => url,
        other => panic!("expected a browser login, got {other:?}"),
    }
}

/// A browser that logs in and follows every redirect, on this machine or elsewhere.
fn browse(prefix: &[&str], url: &str) {
    let ca = env("FEROVPN_GATEWAY_CA");
    let command = [prefix, &["curl", "-sSL", "--max-time", "10", "--cacert", &ca, url]].concat();
    let (loaded, page) = run(command[0], &command[1..]);
    assert!(loaded && page == "You have logged in.", "{page}");
}

async fn sso_with_a_local_browser() {
    let mut login = start(&gateway("sso.test")).await;
    let url = login_address(&mut login).await;
    browse(&[], &url);
    let session = done(&mut login).await;
    check_tunnel("sso.test", "10.77.0.1", session).await;
}

/// The browser is on another machine and nothing is forwarded. The user copies the
/// address of the page that did not load.
async fn sso_with_a_pasted_address() {
    let mut login = start(&gateway("sso.test")).await;
    let url = login_address(&mut login).await;
    let ca = env("FEROVPN_GATEWAY_CA");
    let format = "%{redirect_url}";
    let (_, address) = run("curl", &["-sS", "--cacert", &ca, "-w", format, &url]);
    assert!(address.starts_with("http://localhost:29786/api/sso/"), "{address}");

    // Mistakes do not end the login.
    let result = openconnect::finish_in_browser(&url).await;
    assert!(matches!(result, Err(CallbackError::NotACallback)), "{result:?}");
    let result = openconnect::finish_in_browser("http://localhost:29786/api/sso/!").await;
    assert!(matches!(result, Err(CallbackError::Refused)), "{result:?}");

    openconnect::finish_in_browser(&address).await.unwrap();
    let session = done(&mut login).await;
    check_tunnel("sso.test", "10.77.0.1", session).await;

    let result = openconnect::finish_in_browser(&address).await;
    assert!(matches!(result, Err(CallbackError::NotWaiting(_))), "{result:?}");
}

/// The browser is on another machine, which forwards the port over SSH.
async fn sso_through_an_ssh_forward() {
    let laptop = ["ip", "netns", "exec", "ferovpn-laptop"];
    for target in ["localhost", "[::1]"] {
        let forward = format!("29786:{target}:29786");
        let config = env("FEROVPN_LAPTOP_SSH_CONFIG");
        let mut ssh = Command::new(laptop[0]);
        ssh.args(&laptop[1..]).args(["ssh", "-F", &config, "-N", "-L", &forward, "server"]);
        let _ssh = Background(ssh.spawn().unwrap());

        let mut login = start(&gateway("sso.test")).await;
        let url = login_address(&mut login).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        browse(&laptop, &url);
        let session = done(&mut login).await;
        check_tunnel("sso.test", "10.77.0.1", session).await;
    }
}

async fn sso_that_cannot_work() {
    let embedded = Gateway { address: "https://sso.test/embedded".into(), ..gateway("sso.test") };
    let result = next(&mut start(&embedded).await).await;
    assert!(matches!(result, Err(LoginError::UnsupportedSingleSignOn)), "{result:?}");

    let _busy = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 29786)).unwrap();
    let result = next(&mut start(&gateway("sso.test")).await).await;
    assert!(matches!(result, Err(LoginError::BrowserPort(_))), "{result:?}");
}

async fn host_check_is_refused() {
    let gateway = Gateway { address: "https://sso.test/hostcheck".into(), ..gateway("sso.test") };
    let result = next(&mut start(&gateway).await).await;
    assert!(matches!(result, Err(LoginError::HostCheck)), "{result:?}");
}

#[tokio::main]
async fn main() {
    if openconnect::run_as_browser() {
        return;
    }
    let wanted: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with('-')).collect();
    if wanted.is_empty() {
        println!("skipped: needs a private NetworkManager and gateways");
        return;
    }
    let mut ran = 0;
    macro_rules! tests {
        ($($name:ident in $group:literal),* $(,)?) => {$(
            if wanted.iter().any(|w| ["all", $group, stringify!($name)].contains(&w.as_str())) {
                println!("{} ...", stringify!($name));
                $name().await;
                ran += 1;
            }
        )*};
    }
    tests! {
        password in "forms",
        one_time_code in "forms",
        certificate in "forms",
        rejected_session in "forms",
        session_stays_off_the_disk in "forms",
        host_check_is_refused in "forms",
        sso_with_a_local_browser in "sso",
        sso_with_a_pasted_address in "sso",
        sso_that_cannot_work in "sso",
        sso_through_an_ssh_forward in "ssh",
    }
    assert!(ran > 0, "there is no test called {wanted:?}");
    println!("{ran} passed");
}
