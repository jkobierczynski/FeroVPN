//! The secret agent: NetworkManager asks it for passwords, and it asks the user.
//!
//! NetworkManager stores an answer for all users if the profile does not say that it must
//! not. A one-time code must never end up there, least of all in place of the password. So
//! some questions are refused, and [`Refusals`] tells the user why.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ferovpn_core::certificate;
use ferovpn_core::openvpn::{CodePrompt, KeyFile};
use ferovpn_core::secrets::{SecretField, SecretRequest};
use ferovpn_core::t;
use futures_util::StreamExt;
use tokio::sync::{mpsc, oneshot};
use zbus::message::{Header, Type};
use zbus::wire::{OwnedObjectPath, OwnedVariant};
use zbus::{Connection, DBusError, MatchRule, MessageStream, interface};
use zeroize::Zeroizing;

use crate::dbus::AgentManagerProxy;
use crate::openvpn::{self, ANSWER_FLAGS};
use crate::plugins;
use crate::settings::{FLAG_AGENT_OWNED, FLAG_NOT_REQUIRED, FLAG_NOT_SAVED, Settings, StringMap};

const PATH: &str = "/org/freedesktop/NetworkManager/SecretAgent";
const NM: &str = "org.freedesktop.NetworkManager";

/// Without this, NetworkManager does not pass on what a server asks during the login.
const CAPABILITY_VPN_HINTS: u32 = 1;

// NMSecretAgentGetSecretsFlags
const ALLOW_INTERACTION: u32 = 1;
const REQUEST_NEW: u32 = 2;

// What the plugin puts in front of a hint.
const MESSAGE: &str = "x-vpn-message:";
const CHALLENGE: &str = "x-dynamic-challenge:";
const CHALLENGE_ECHO: &str = "x-dynamic-challenge-echo:";

/// The plugin says this when it is not passing on a question from the server. It is
/// translated if the whole system is.
const PLAIN_MESSAGES: [&str; 5] = [
    "A password is required.",
    "A username is required.",
    "A username and password are required.",
    "A private key password is required.",
    "An HTTP Proxy password is required.",
];

/// Why a question was not answered, by the UUID of the profile.
#[derive(Debug, Clone, Default)]
pub(crate) struct Refusals(Arc<Mutex<HashMap<String, String>>>);

impl Refusals {
    pub(crate) fn take(&self, uuid: &str) -> Option<String> {
        self.0.lock().unwrap().remove(uuid)
    }

    fn add(&self, uuid: &str, reason: String) {
        self.0.lock().unwrap().insert(uuid.to_owned(), reason);
    }
}

#[derive(Debug, DBusError)]
#[zbus(prefix = "org.freedesktop.NetworkManager.SecretAgent")]
enum AgentError {
    /// Ends the attempt, and no other agent is asked.
    UserCanceled(String),
    AgentCanceled(String),
    NotAuthorized(String),
}

/// Questions that are waiting for the user, by profile and section.
type Waiting = Arc<Mutex<HashMap<(OwnedObjectPath, String), oneshot::Sender<()>>>>;

struct Agent {
    /// The UUID of the only profile to answer for.
    only: Option<String>,
    requests: mpsc::Sender<SecretRequest>,
    refusals: Refusals,
    waiting: Waiting,
}

#[interface(name = "org.freedesktop.NetworkManager.SecretAgent")]
impl Agent {
    #[expect(clippy::too_many_arguments, reason = "NetworkManager decides what it sends")]
    async fn get_secrets(
        &self,
        #[zbus(connection)] bus: &Connection,
        #[zbus(header)] header: Header<'_>,
        connection: Settings,
        path: OwnedObjectPath,
        setting_name: String,
        hints: Vec<String>,
        flags: u32,
    ) -> Result<Settings, AgentError> {
        // The bus should not let anyone else ask, but its configuration is not ours.
        if !is_networkmanager(bus, &header).await {
            return Err(AgentError::NotAuthorized(String::new()));
        }
        let text = |key| connection.get_str("connection", key).unwrap_or_default().to_owned();
        let (uuid, profile) = (text("uuid"), text("id"));
        // With an empty answer NetworkManager goes on to the next agent. An error could make
        // it withhold the secrets that it stores itself.
        if setting_name != "vpn"
            || self.only.as_ref().is_some_and(|only| *only != uuid)
            || connection.get_str("vpn", "service-type") != Some(openvpn::SERVICE)
            || flags & ALLOW_INTERACTION == 0
        {
            return Ok(answer(StringMap::new()));
        }
        let refuse = |reason: String| {
            self.refusals.add(&uuid, reason.clone());
            Err(AgentError::UserCanceled(reason))
        };
        let new_ones = flags & REQUEST_NEW != 0;
        let question = match question(&connection, &hints, new_ones, supports_answers()) {
            Ok(question) if question.items.is_empty() => return Ok(answer(StringMap::new())),
            Ok(question) => question,
            Err(reason) => return refuse(reason),
        };

        let (sender, receiver) = oneshot::channel();
        let fields = question.items.iter().flat_map(Item::fields).collect();
        let (message, note) = (question.message.clone(), question.note.clone());
        let request = SecretRequest { profile, message, note, fields, answer: sender };
        if self.requests.send(request).await.is_err() {
            return Ok(answer(StringMap::new()));
        }
        let (cancel, cancelled) = oneshot::channel();
        let key = (path, setting_name);
        self.waiting.lock().unwrap().insert(key.clone(), cancel);
        let result = tokio::select! {
            values = receiver => values.ok(),
            // Dropping the receiver tells the interface to stop asking.
            _ = cancelled => {
                self.refusals.add(&uuid, t!("login-not-answered"));
                return Err(AgentError::AgentCanceled("no longer needed".to_owned()));
            }
        };
        self.waiting.lock().unwrap().remove(&key);
        match result {
            Some(values) => Ok(answer(question.secrets(values))),
            None if question.is_retry => refuse(t!("reason-login")),
            None => refuse(t!("login-cancelled")),
        }
    }

    /// Another agent has answered, or it took too long.
    fn cancel_get_secrets(&self, path: OwnedObjectPath, setting_name: String) {
        drop(self.waiting.lock().unwrap().remove(&(path, setting_name)));
    }

    // Keyrings are left to the desktop's own agent.
    fn save_secrets(&self, _connection: Settings, _path: OwnedObjectPath) {}

    fn delete_secrets(&self, _connection: Settings, _path: OwnedObjectPath) {}
}

async fn is_networkmanager(bus: &Connection, header: &Header<'_>) -> bool {
    let Ok(names) = zbus::fdo::DBusProxy::new(bus).await else { return false };
    let Ok(name) = NM.try_into() else { return false };
    let owner = names.get_name_owner(name).await;
    owner.is_ok_and(|owner| header.sender().is_some_and(|sender| *sender == owner))
}

fn answer(secrets: StringMap) -> Settings {
    let mut answer = Settings::default();
    answer.section_mut("vpn").insert("secrets".to_owned(), OwnedVariant::from(secrets));
    answer
}

/// Whether the plugin keeps the answer to a server's question apart from the password.
fn supports_answers() -> bool {
    let key = ANSWER_FLAGS.to_owned();
    plugins::unknown_settings(openvpn::SERVICE, std::iter::once(&key)).is_empty()
}

struct Question {
    message: Option<String>,
    note: Option<String>,
    /// The server has refused the last answer.
    is_retry: bool,
    items: Vec<Item>,
}

/// One secret that NetworkManager wants.
struct Item {
    /// NetworkManager's name for it.
    key: String,
    label: String,
    echo: bool,
    /// Asked for as well, and sent as a part of this secret.
    code: Option<CodePrompt>,
}

impl Item {
    fn fields(&self) -> Vec<SecretField> {
        let mut fields = vec![SecretField { label: self.label.clone(), echo: self.echo }];
        fields.extend(self.code.as_ref().map(|code| SecretField {
            label: match code.text.is_empty() {
                true => t!("field-one-time-code"),
                false => ferovpn_core::text::clean(&code.text),
            },
            echo: code.echo,
        }));
        fields
    }
}

impl Question {
    fn secrets(&self, values: Vec<Zeroizing<String>>) -> StringMap {
        let mut values = values.into_iter();
        let mut secrets = StringMap::new();
        for item in &self.items {
            let value = values.next().unwrap_or_default();
            let value = match &item.code {
                None => value,
                Some(code) => with_code(&value, &values.next().unwrap_or_default(), code.joined),
            };
            // An empty answer to something that may not be needed is no answer.
            if !value.is_empty() {
                secrets.insert(item.key.clone(), value.to_string());
            }
        }
        secrets
    }
}

/// How OpenVPN sends a password and a one-time code together.
fn with_code(password: &str, code: &str, joined: bool) -> Zeroizing<String> {
    Zeroizing::new(match joined {
        true => format!("{password}{code}"),
        false => format!("SCRV1:{}:{}", STANDARD.encode(password), STANDARD.encode(code)),
    })
}

/// Decides what to ask, or says why it must not be asked.
fn question(
    connection: &Settings,
    hints: &[String],
    new_ones: bool,
    supports_answers: bool,
) -> Result<Question, String> {
    let data = connection.string_map("vpn", "data");
    let stored = connection.string_map("vpn", "secrets");
    let flags = |key: &str| {
        data.get(&format!("{key}-flags")).and_then(|flags| flags.parse().ok()).unwrap_or(0u32)
    };
    // Any other flag means that NetworkManager stores the answer.
    let is_kept_out = |key| flags(key) & (FLAG_NOT_SAVED | FLAG_AGENT_OWNED) != 0;
    let password = |key: &str| Item {
        key: key.to_owned(),
        label: match key {
            "cert-pass" => t!("field-key-password"),
            "http-proxy-password" => t!("label-proxy-password"),
            _ => t!("field-password"),
        },
        echo: false,
        code: if key == "password" { openvpn::code(&data) } else { None },
    };

    let mut question = Question { message: None, note: None, is_retry: false, items: Vec::new() };
    let mut server_asks = None;
    for hint in hints {
        if let Some(text) = hint.strip_prefix(MESSAGE) {
            server_asks = Some(text).filter(|text| !PLAIN_MESSAGES.contains(text));
        } else if let Some(key) =
            hint.strip_prefix(CHALLENGE).or_else(|| hint.strip_prefix(CHALLENGE_ECHO))
        {
            if flags(key) & FLAG_NOT_SAVED == 0 {
                return Err(t!("answer-would-be-stored"));
            }
            let echo = hint.starts_with(CHALLENGE_ECHO);
            let (key, label) = (key.to_owned(), t!("label-answer"));
            question.items.push(Item { key, label, echo, code: None });
        } else if matches!(hint.as_str(), "password" | "cert-pass" | "http-proxy-password") {
            question.items.push(password(hint));
        } else {
            // The user's name, for one, can only come from the profile.
            return Err(t!("login-needs-setting", name = hint));
        }
    }

    if hints.is_empty() {
        let is_missing = |key: &str| {
            flags(key) & FLAG_NOT_REQUIRED == 0
                && (new_ones || stored.get(key).is_none_or(String::is_empty))
        };
        let kind = data.get("connection-type").map(String::as_str).unwrap_or_default();
        if matches!(kind, "tls" | "password-tls") && key_is_encrypted(&data) {
            question.items.extend(is_missing("cert-pass").then(|| password("cert-pass")));
        }
        if matches!(kind, "password" | "password-tls") {
            question.items.extend(is_missing("password").then(|| password("password")));
        }
        if data.contains_key("http-proxy-username") {
            let key = "http-proxy-password";
            question.items.extend(is_missing(key).then(|| password(key)));
        }
    } else if !supports_answers && let (Some(_), [item]) = (server_asks, &mut question.items[..]) {
        // Older plugins ask for the answer in place of the password.
        if !is_kept_out("password") {
            return Err(t!("answer-would-be-stored"));
        }
        (item.label, item.code) = (t!("label-answer"), None);
    }

    let asks_again = !hints.is_empty()
        && question.items.iter().all(|item| {
            matches!(item.key.as_str(), "password" | "cert-pass" | "http-proxy-password")
        });
    question.message = match server_asks {
        // This may be the plugin's own sentence in another language.
        Some(text) => Some(text.to_owned()),
        None if asks_again => Some(t!("login-try-again")),
        None => None,
    };
    question.is_retry = asks_again && server_asks.is_none();
    if question.items.iter().any(|item| !is_kept_out(&item.key)) {
        if question.items.iter().any(|item| item.code.is_some() && !is_kept_out(&item.key)) {
            return Err(t!("answer-would-be-stored"));
        }
        question.note = Some(t!("will-be-stored"));
    }
    Ok(question)
}

/// Whether the private key has a password. If that cannot be told, it is better to ask.
fn key_is_encrypted(data: &StringMap) -> bool {
    let Some(path) = data.get("key") else { return false };
    let file = KeyFile::Path(openvpn::unescape(path));
    certificate::content(&file).map_or(true, |content| certificate::is_encrypted(&content))
}

/// Answers NetworkManager's questions until the receiver is dropped.
pub(crate) async fn start(
    bus: &Connection,
    only: Option<String>,
    refusals: Refusals,
) -> zbus::Result<mpsc::Receiver<SecretRequest>> {
    // Subscribed first, so that no restart falls between.
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender("org.freedesktop.DBus")
        .member("NameOwnerChanged")
        .arg(0, NM)
        .build()?;
    let mut owners = MessageStream::for_match_rule(rule, bus, None).await?;

    let (requests, receiver) = mpsc::channel(8);
    let agent = Agent { only, requests: requests.clone(), refusals, waiting: Waiting::default() };
    bus.object_server().at(PATH, agent).await?;
    // If this fails, NetworkManager is not running, and registering waits until it is.
    let _ = register(bus).await;
    let bus = bus.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = requests.closed() => break,
                message = owners.next() => {
                    let Some(Ok(message)) = message else { break };
                    let owner = message.body().deserialize::<(&str, &str, &str)>().map(|o| o.2.to_owned());
                    if owner.is_ok_and(|owner| !owner.is_empty()) {
                        register_patiently(&bus).await;
                    }
                }
            }
        }
        if let Ok(agents) = AgentManagerProxy::new(&bus).await {
            let _ = agents.unregister().await;
        }
        let _ = bus.object_server().remove::<Agent, _>(PATH).await;
    });
    Ok(receiver)
}

/// NetworkManager appears on the bus a little before it takes agents.
async fn register_patiently(bus: &Connection) {
    for _ in 0..10 {
        if register(bus).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn register(bus: &Connection) -> zbus::Result<()> {
    // Every agent of a user needs a name of its own.
    let name = format!("ferovpn.{}", std::process::id());
    let agents = AgentManagerProxy::new(bus).await?;
    agents.register_with_capabilities(&name, CAPABILITY_VPN_HINTS).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(data: &[(&str, &str)], secrets: &[(&str, &str)]) -> Settings {
        let map = |entries: &[(&str, &str)]| -> StringMap {
            entries.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
        };
        let mut settings = Settings::default();
        let vpn = settings.section_mut("vpn");
        vpn.insert("data".into(), map(data).into());
        vpn.insert("secrets".into(), map(secrets).into());
        settings
    }

    fn labels(question: &Question) -> Vec<String> {
        question.items.iter().flat_map(Item::fields).map(|field| field.label).collect()
    }

    const CODE: (&str, &str) = ("no-secret", "ferovpn-static-challenge:e:Token");
    const ASK: (&str, &str) = ("password-flags", "2");
    const TYPE: (&str, &str) = ("connection-type", "password");

    fn hints(hints: &[&str]) -> Vec<String> {
        hints.iter().map(|hint| hint.to_string()).collect()
    }

    #[test]
    fn a_password_and_a_code_go_together() {
        let question = question(&connection(&[TYPE, ASK, CODE], &[]), &[], false, true).unwrap();
        assert_eq!(labels(&question), ["Password", "Token"]);
        assert_eq!((question.message.as_ref(), question.note.as_ref()), (None, None));
        let values = ["pässword", "123456"].map(|text| Zeroizing::new(text.to_owned()));
        let secrets = question.secrets(values.into());
        assert_eq!(secrets["password"], "SCRV1:cMOkc3N3b3Jk:MTIzNDU2");
        assert_eq!(*with_code("a", "1", true), "a1");
    }

    #[test]
    fn only_what_is_missing_is_asked() {
        let ask = |data: &[_], secrets: &[_], new| {
            labels(&question(&connection(data, secrets), &[], new, true).unwrap())
        };
        let stored = [("password", "x")];
        assert!(ask(&[TYPE], &stored, false).is_empty());
        assert_eq!(ask(&[TYPE], &stored, true), ["Password"]);
        assert!(ask(&[TYPE, ("password-flags", "4")], &[], false).is_empty());
        // The key cannot be read here, so it may have a password.
        let tls = [("connection-type", "tls"), ("key", "/does/not/exist")];
        assert_eq!(ask(&tls, &[], false), ["Private key password"]);
        let proxy = [("connection-type", "static-key"), ("http-proxy-username", "x")];
        assert_eq!(ask(&proxy, &[], false), ["Proxy password"]);
    }

    #[test]
    fn a_code_is_never_stored() {
        let old = hints(&["password", "x-vpn-message:Enter the code"]);
        let new =
            hints(&["x-vpn-message:Enter the code", "x-dynamic-challenge:challenge-response"]);
        let keyring = ("password-flags", "1");
        let answers = (ANSWER_FLAGS, "2");
        for (data, hints, supported, allowed) in [
            (&[TYPE, ASK][..], &old, false, true),
            (&[TYPE, keyring], &old, false, true),
            // Here the answer would take the place of the stored password.
            (&[TYPE], &old, false, false),
            (&[TYPE, answers], &new, true, true),
            (&[TYPE, ASK], &new, true, false),
        ] {
            let result = question(&connection(data, &[]), hints, false, supported);
            assert_eq!(result.is_ok(), allowed, "{data:?} {hints:?}");
            if let Ok(question) = result {
                assert_eq!(question.message.as_deref(), Some("Enter the code"));
                assert_eq!(labels(&question), ["Answer"]);
            }
        }
        let no_flags = question(&connection(&[TYPE, CODE], &[]), &[], false, true);
        assert!(no_flags.is_err());
    }

    #[test]
    fn a_refused_password_is_asked_again() {
        let again = hints(&["password", "x-vpn-message:A password is required."]);
        for supported in [false, true] {
            let question =
                question(&connection(&[TYPE, ASK, CODE], &[]), &again, false, supported).unwrap();
            assert_eq!(labels(&question), ["Password", "Token"]);
            assert!(question.message.unwrap().contains("again"));
        }
        // A stored password may be replaced, but not without saying so.
        let question = question(&connection(&[TYPE], &[]), &again, false, true).unwrap();
        assert!(question.note.is_some());
    }

    #[test]
    fn a_missing_user_name_is_explained() {
        let hints = hints(&["username", "password"]);
        assert!(question(&connection(&[TYPE, ASK], &[]), &hints, false, true).is_err());
    }
}
