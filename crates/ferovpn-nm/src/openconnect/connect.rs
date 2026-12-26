use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferovpn_core::SaveError;
use futures_util::StreamExt;
use thiserror::Error;
use zbus::message::Type;
use zbus::wire::{ObjectPath, OwnedObjectPath, OwnedVariant};
use zbus::{MatchRule, MessageStream, interface};

use super::session::Session;
use crate::settings::FLAG_NOT_SAVED;
use crate::{NetworkManager, Settings};

const SERVICE: &str = "org.freedesktop.NetworkManager.openconnect";
const AGENT_PATH: &str = "/org/freedesktop/NetworkManager/SecretAgent";
const TIMEOUT: Duration = Duration::from_secs(60);

// NMVpnConnectionState
const VPN_ACTIVATED: u32 = 5;
const VPN_FAILED: u32 = 6;
const VPN_DISCONNECTED: u32 = 7;
// NMActiveConnectionStateReason
const REASON_NO_SECRETS: u32 = 9;
const REASON_LOGIN_FAILED: u32 = 10;
// NMVpnPluginFailure
const PLUGIN_LOGIN_FAILED: u32 = 0;

/// Everything in a [`Session`]. NetworkManager can write a secret to disk
/// unless the profile says that it must not.
const SESSION_SECRETS: [&str; 4] = ["cookie", "gateway", "gwcert", "resolve"];

#[derive(Debug, Error)]
pub enum ConnectError {
    #[error(transparent)]
    Profile(#[from] SaveError),
    #[error("this is not an OpenConnect profile")]
    WrongType,
    /// Connecting would leave the session in the profile's file.
    #[error("the profile lets NetworkManager store the login: {} must be 2", .0.join(", "))]
    WouldStoreSession(Vec<String>),
    #[error("the gateway no longer accepts this login")]
    SessionRejected,
    #[error("NetworkManager did not get the login")]
    NoSecrets,
    /// NetworkManager does not say more. Some gateways refuse an old login this way.
    #[error("the tunnel did not start: the gateway refused it or cannot be reached (reason {0})")]
    Failed(u32),
    #[error("the connection did not come up in time")]
    TimedOut,
    #[error("NetworkManager reported an error: {0}")]
    Bus(#[from] zbus::Error),
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager"
)]
trait Activation {
    fn activate_connection(
        &self,
        connection: &ObjectPath<'_>,
        device: &ObjectPath<'_>,
        specific_object: &ObjectPath<'_>,
    ) -> zbus::Result<OwnedObjectPath>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.AgentManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager/AgentManager"
)]
trait AgentManager {
    fn register(&self, identifier: &str) -> zbus::Result<()>;
    fn unregister(&self) -> zbus::Result<()>;
}

/// Hands one session to NetworkManager, once.
struct Agent {
    uuid: String,
    session: Arc<Mutex<Option<Session>>>,
}

#[interface(name = "org.freedesktop.NetworkManager.SecretAgent")]
impl Agent {
    fn get_secrets(
        &self,
        connection: Settings,
        _path: OwnedObjectPath,
        setting_name: &str,
        _hints: Vec<String>,
        _flags: u32,
    ) -> Settings {
        let ours =
            setting_name == "vpn" && connection.get_str("connection", "uuid") == Some(&self.uuid);
        let session = if ours { self.session.lock().unwrap().take() } else { None };
        // The empty answer lets NetworkManager go on to other agents. An error would
        // make it withhold the secrets it stores itself.
        let secrets = session.map(|session| session.secrets()).unwrap_or_default();
        let mut answer = Settings::default();
        answer.section_mut("vpn").insert("secrets".to_owned(), OwnedVariant::from(secrets));
        answer
    }

    fn save_secrets(&self, _connection: Settings, _path: OwnedObjectPath) {}

    fn delete_secrets(&self, _connection: Settings, _path: OwnedObjectPath) {}

    fn cancel_get_secrets(&self, _path: OwnedObjectPath, _setting_name: &str) {}
}

impl NetworkManager {
    /// Brings up an OpenConnect profile with the result of a login.
    ///
    /// The login comes first because NetworkManager waits only two minutes for
    /// secrets, and a user who is logging in can need longer.
    pub async fn connect(&self, uuid: &str, session: Session) -> Result<(), ConnectError> {
        let profile = self.open(uuid).await?;
        if profile.settings().get_str("vpn", "service-type") != Some(SERVICE) {
            return Err(ConnectError::WrongType);
        }
        let stored = stored_secrets(profile.settings());
        if !stored.is_empty() {
            return Err(ConnectError::WouldStoreSession(stored));
        }

        // NetworkManager asks agents of the process that started a connection first, so
        // the desktop's own login window stays away.
        let session = Arc::new(Mutex::new(Some(session)));
        let agent = Agent { uuid: uuid.to_owned(), session: session.clone() };
        self.bus.object_server().at(AGENT_PATH, agent).await?;
        let agents = AgentManagerProxy::new(&self.bus).await?;
        let result = match agents.register("ferovpn").await {
            Ok(()) => {
                let result = self.activate(&profile.path).await;
                let _ = agents.unregister().await;
                result
            }
            Err(e) => Err(e.into()),
        };
        session.lock().unwrap().take();
        self.bus.object_server().remove::<Agent, _>(AGENT_PATH).await?;
        result
    }

    async fn activate(&self, profile: &ObjectPath<'_>) -> Result<(), ConnectError> {
        // Listening starts first, because a connection can fail before the call returns.
        let states = self.signals("VpnStateChanged", "Connection").await?;
        let failures = self.signals("Failure", "Plugin").await?;
        let mut signals = futures_util::stream::select(states, failures);

        let root = ObjectPath::try_from("/").expect("/ is a valid path");
        let manager = ActivationProxy::new(&self.bus).await?;
        let active = manager.activate_connection(profile, &root, &root).await?;

        let outcome = async {
            let mut rejected = false;
            while let Some(message) = signals.next().await {
                let message = message?;
                let header = message.header();
                if header.member().is_some_and(|member| member == "Failure") {
                    // The plugin says why, but NetworkManager does not pass it on. This
                    // may be another VPN's plugin, so it only explains a failure.
                    rejected |= message.body().deserialize::<u32>()? == PLUGIN_LOGIN_FAILED;
                    continue;
                }
                if header.path().is_none_or(|path| *path != *active) {
                    continue;
                }
                match message.body().deserialize::<(u32, u32)>()? {
                    (VPN_ACTIVATED, _) => return Ok(()),
                    (VPN_FAILED | VPN_DISCONNECTED, REASON_NO_SECRETS) => {
                        return Err(ConnectError::NoSecrets);
                    }
                    (VPN_FAILED | VPN_DISCONNECTED, reason) => {
                        return Err(if rejected || reason == REASON_LOGIN_FAILED {
                            ConnectError::SessionRejected
                        } else {
                            ConnectError::Failed(reason)
                        });
                    }
                    _ => {}
                }
            }
            Err(ConnectError::TimedOut)
        };
        tokio::time::timeout(TIMEOUT, outcome).await.unwrap_or(Err(ConnectError::TimedOut))
    }

    async fn signals(&self, member: &str, interface: &str) -> zbus::Result<MessageStream> {
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .interface(format!("org.freedesktop.NetworkManager.VPN.{interface}"))
            .member(member)
            .build()?;
        MessageStream::for_match_rule(rule, &self.bus, None).await
    }
}

fn stored_secrets(settings: &Settings) -> Vec<String> {
    let data = settings.string_map("vpn", "data");
    SESSION_SECRETS
        .iter()
        .map(|secret| format!("{secret}-flags"))
        .filter(|name| {
            let flags = data.get(name).and_then(|flags| flags.parse::<u32>().ok()).unwrap_or(0);
            flags & FLAG_NOT_SAVED == 0
        })
        .collect()
}
