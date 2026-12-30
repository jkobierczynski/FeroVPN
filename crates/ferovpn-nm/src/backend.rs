//! The [`Backend`] that the interfaces use.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ferovpn_core::backend::{Action, Backend, Permission, Saved};
use ferovpn_core::profile::{
    Config, ConnState, Draft, Kind, LocalNetwork, Profile, ProfileChange, ProfileEntry, ProfileId,
    RawSettings, Status, Traffic,
};
use ferovpn_core::secrets::SecretRequest;
use ferovpn_core::wireguard::is_interface_name;
use ferovpn_core::{Error, SaveError, Verification, t};
use futures_util::StreamExt;
use futures_util::future::join_all;
use futures_util::stream::BoxStream;
use ipnet::IpNet;
use zbus::message::Type;
use zbus::wire::{ObjectPath, OwnedObjectPath, OwnedVariant};
use zbus::{MatchRule, MessageStream};

use crate::client::{Current, UPDATE_BLOCK_AUTOCONNECT, error, read_all};
use crate::dbus::{ManagerProxy, SettingsServiceProxy};
use crate::edit::{Edit, with_secrets};
use crate::settings::{FLAG_NOT_SAVED, Section, Settings};
use crate::wireguard::{dicts, string};
use crate::{NetworkManager, OpenProfile, agent, key_files, openvpn, plugins, wireguard};

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";

/// Longer than NetworkManager lets a user think about a password.
const UP_TIMEOUT: Duration = Duration::from_secs(180);
/// How long a new connection may take to show its addresses.
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(2);
const DOWN_TIMEOUT: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(50);

const ADD_TO_DISK: u32 = 0x1;
/// The profile only describes an interface that another program made.
const FLAG_EXTERNAL: u32 = 0x8;

// NMActiveConnectionState
const ACTIVATING: u32 = 1;
const ACTIVATED: u32 = 2;
const DEACTIVATING: u32 = 3;
const DEACTIVATED: u32 = 4;

// NMDeviceType: neither tunnels nor the loopback interface are a local network.
const NOT_LOCAL: [u32; 4] = [16, 17, 29, 32];

struct Active {
    path: OwnedObjectPath,
    properties: Section,
}

impl Active {
    fn state(&self) -> u32 {
        self.properties.get("State").and_then(|state| state.downcast_ref().ok()).unwrap_or(0)
    }
}

impl NetworkManager {
    async fn manager(&self) -> Result<ManagerProxy<'_>, Error> {
        ManagerProxy::new(&self.bus).await.map_err(failure)
    }

    async fn settings_service(&self) -> Result<SettingsServiceProxy<'_>, Error> {
        SettingsServiceProxy::new(&self.bus).await.map_err(failure)
    }

    async fn properties(&self, path: &ObjectPath<'_>, interface: &str) -> zbus::Result<Section> {
        let proxy = zbus::fdo::PropertiesProxy::builder(&self.bus)
            .destination(NM)
            .path(path)
            .build()
            .await?;
        let interface = format!("{NM}.{interface}");
        Ok(proxy.get_all(interface.as_str().try_into()?).await?.into_iter().collect())
    }

    async fn active(&self) -> Result<Vec<Active>, Error> {
        let paths = self.manager().await?.active_connections().await.map_err(failure)?;
        let active = paths.into_iter().map(|path| async move {
            // One that disappears while we look is not active.
            let properties = self.properties(&path, "Connection.Active").await.ok()?;
            Some(Active { path, properties })
        });
        Ok(join_all(active).await.into_iter().flatten().collect())
    }

    async fn active_with(&self, id: &ProfileId) -> Result<Option<Active>, Error> {
        let is_it = |active: &Active| string(&active.properties, "Uuid") == Some(&id.0);
        Ok(self.active().await?.into_iter().find(is_it))
    }

    async fn status_of(&self, active: &Active) -> Status {
        let mut status = Status {
            state: match active.state() {
                ACTIVATING => ConnState::Connecting,
                ACTIVATED => ConnState::Up,
                DEACTIVATING => ConnState::Disconnecting,
                _ => ConnState::Down,
            },
            ..Status::default()
        };
        for (_, net) in self.nets(&active.properties).await {
            status.addresses.push(net.addr());
        }
        // For a VPN plugin the device is the one that the tunnel runs over.
        if string(&active.properties, "Type") == Some("wireguard")
            && let Some(devices) = active.properties.get("Devices")
            && let Ok(devices) = Vec::<OwnedObjectPath>::try_from(devices.clone())
            && let Some(device) = devices.first()
            && let Ok(device) = self.properties(device, "Device").await
            && let Some(interface) = string(&device, "Interface")
        {
            status.traffic = traffic(interface);
            status.interface = Some(interface.to_owned());
        }
        status
    }

    /// The addresses that an active connection or a device has now.
    async fn nets(&self, properties: &Section) -> Vec<(&'static str, IpNet)> {
        let mut nets = Vec::new();
        for (key, interface) in [("Ip4Config", "IP4Config"), ("Ip6Config", "IP6Config")] {
            let Some(path) = object_path(properties.get(key)) else { continue };
            let Ok(config) = self.properties(&path, interface).await else { continue };
            for address in dicts(config.get("AddressData")) {
                let ip = string(&address, "address").and_then(|ip| ip.parse::<IpAddr>().ok());
                let prefix =
                    address.get("prefix").and_then(|prefix| prefix.downcast_ref::<u32>().ok());
                if let (Some(ip), Some(prefix)) = (ip, prefix)
                    && let Ok(net) = IpNet::new(ip, prefix.min(128) as u8)
                {
                    nets.push((key, net));
                }
            }
        }
        nets
    }

    /// Reads a profile, or returns `None` if it is not a VPN.
    async fn entry(
        &self,
        path: OwnedObjectPath,
        plugins: Option<&HashSet<String>>,
    ) -> Result<Option<ProfileEntry>, SaveError> {
        let proxy = self.proxy(&path).await?;
        let settings = proxy.get_settings().await.map_err(error)?;
        let kind = settings.get_str("connection", "type");
        // Only for these, because every call counts with a hundred profiles.
        let external = kind == Some("wireguard")
            && proxy.flags().await.is_ok_and(|flags| flags & FLAG_EXTERNAL != 0);
        Ok(to_entry(path, settings, external, plugins))
    }

    async fn create(&self, draft: &Draft) -> Result<Saved, Error> {
        let backend = |e: std::io::Error| SaveError::Backend(e.to_string());
        let uuid = std::fs::read_to_string("/proc/sys/kernel/random/uuid").map_err(backend)?;
        let uuid = uuid.trim();
        let (settings, folder, left_out) = match &draft.config {
            Config::WireGuard(profile) => {
                (wireguard::new_settings(draft, profile, uuid), None, Vec::new())
            }
            Config::OpenVpn(profile) => {
                let mut profile = profile.clone();
                let folder = key_files::write(&mut profile, uuid)
                    .map_err(|e| SaveError::Backend(t!("key-files-failed", reason = e)))?;
                let mut settings = openvpn::new_settings(draft, &profile, uuid);
                let left_out = leave_out_unknown(&mut settings);
                (settings, folder, left_out)
            }
        };
        let result = self.add(&settings).await;
        if let (Err(_), Some(folder)) = (&result, &folder) {
            key_files::remove_folder(folder);
        }
        let mut verification = result?;
        if !left_out.is_empty() {
            match &mut verification {
                Verification::Differs(names) => names.extend(left_out),
                Verification::Exact => verification = Verification::Differs(left_out),
                Verification::Unavailable(_) => {}
            }
        }
        Ok(Saved { id: ProfileId(uuid.to_owned()), verification })
    }

    async fn add(&self, settings: &Settings) -> Result<Verification, Error> {
        let service = self.settings_service().await?;
        let flags = ADD_TO_DISK | UPDATE_BLOCK_AUTOCONNECT;
        let added = service.add_connection2(settings, flags, HashMap::new()).await;
        let (path, _) = added.map_err(failure)?;

        let proxy = self.proxy(&path).await?;
        let stored = async {
            let Current { settings, secrets, .. } = read_all(&proxy).await?;
            with_secrets(&settings, &secrets)
        };
        Ok(match stored.await {
            Ok(stored) => {
                let sent = Settings::default().diff(settings);
                let mut differs = settings.diff(&stored);
                // NetworkManager adds defaults, and leaves out what equals one.
                differs.retain(|name| sent.contains(name) && name != "connection.autoconnect");
                if differs.is_empty() {
                    Verification::Exact
                } else {
                    Verification::Differs(differs.into_iter().collect())
                }
            }
            Err(e) => Verification::Unavailable(e.to_string()),
        })
    }

    /// Makes sure that NetworkManager does not store the answer to a server's question.
    /// Profiles from before the plugin asked for such answers lack the setting for it.
    async fn protect_answers(&self, opened: &OpenProfile) {
        let data = opened.settings.string_map("vpn", "data");
        let key = openvpn::ANSWER_FLAGS.to_owned();
        let has_password = data.get("connection-type").is_some_and(|t| t.starts_with("password"));
        if opened.settings.get_str("vpn", "service-type") == Some(openvpn::SERVICE)
            && has_password
            && !data.contains_key(&key)
            && plugins::unknown_settings(openvpn::SERVICE, std::iter::once(&key)).is_empty()
            // Not worth a question. Without it, the agent refuses to pass on such an answer.
            && matches!(self.permission(Action::Modify).await, Ok(Permission::Granted))
        {
            let edit = Edit::SetVpnData { key, value: FLAG_NOT_SAVED.to_string() };
            let _ = self.apply(opened, &[edit]).await;
        }
    }

    /// A copy of a profile, made with another program, uses the same files.
    async fn any_profile_uses(&self, folder: &std::path::Path) -> bool {
        let Ok(list) = self.list().await else { return true };
        list.iter().any(|entry| {
            let opened = entry.raw.0.downcast_ref::<OpenProfile>();
            let data = opened.map(|opened| opened.settings.string_map("vpn", "data"));
            data.unwrap_or_default().values().any(|v| openvpn::unescape(v).starts_with(folder))
        })
    }

    async fn activate_and_wait(&self, profile: &ObjectPath<'_>) -> Result<(), Error> {
        // Listening starts first, because a connection can fail before the call returns.
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .interface("org.freedesktop.NetworkManager.Connection.Active")
            .member("StateChanged")
            .build()
            .map_err(failure)?;
        let mut signals =
            MessageStream::for_match_rule(rule, &self.bus, None).await.map_err(failure)?;
        let root = ObjectPath::try_from("/").expect("/ is a valid path");
        let manager = self.manager().await?;
        let active = manager.activate_connection(profile, &root, &root).await;
        let active = active.map_err(|e| match failure(e) {
            Error::Profile(SaveError::Backend(detail)) => Error::ConnectFailed(detail),
            other => other,
        })?;

        let outcome = async {
            while let Some(message) = signals.next().await {
                let message = message.map_err(failure)?;
                if message.header().path().is_none_or(|path| *path != *active) {
                    continue;
                }
                match message.body().deserialize::<(u32, u32)>().map_err(failure)? {
                    (ACTIVATED, _) => return Ok(()),
                    (DEACTIVATING | DEACTIVATED, reason) => {
                        return Err(Error::ConnectFailed(failure_reason(reason)));
                    }
                    _ => {}
                }
            }
            Err(Error::Unavailable(t!("no-networkmanager")))
        };
        tokio::time::timeout(UP_TIMEOUT, outcome)
            .await
            .unwrap_or_else(|_| Err(Error::ConnectFailed(t!("reason-timeout"))))
    }
}

#[async_trait]
impl Backend for NetworkManager {
    async fn list(&self) -> Result<Vec<ProfileEntry>, Error> {
        let service = self.settings_service().await?;
        let paths = service.list_connections().await.map_err(failure)?;
        let plugins = plugins::can_tell().then(plugins::installed);
        let entries = paths.into_iter().map(|path| self.entry(path, plugins.as_ref()));
        let mut list = Vec::new();
        for entry in join_all(entries).await {
            match entry {
                Ok(entry) => list.extend(entry),
                // Deleted in the meantime, or another user's.
                Err(SaveError::NotFound | SaveError::NotAuthorised(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        list.sort_by_cached_key(|entry| (entry.name.to_lowercase(), entry.id.0.clone()));
        Ok(list)
    }

    async fn read(&self, id: &ProfileId) -> Result<ProfileEntry, Error> {
        let profile = self.open(&id.0).await?;
        let proxy = self.proxy(&profile.path).await?;
        let read = read_all(&proxy).await.map_err(|e| denied(e.into(), Action::Modify))?;
        let mut entry = to_entry(profile.path, read.settings, false, None)
            .ok_or_else(|| Error::from(SaveError::NotFound))?;
        let opened = entry.raw.0.downcast_ref::<OpenProfile>();
        let settings = &opened.ok_or(SaveError::NotFound)?.settings;
        let complete = with_secrets(settings, &read.secrets)?;
        match &mut entry.profile {
            Profile::WireGuard(profile) => {
                if let Some(complete) = wireguard::from_settings(&complete) {
                    *profile = complete;
                }
            }
            Profile::OpenVpn(profile) => {
                if let Some(complete) = openvpn::from_settings(&complete, true) {
                    **profile = complete;
                }
            }
            Profile::Other { .. } => {}
        }
        Ok(entry)
    }

    async fn save(&self, change: &ProfileChange) -> Result<Saved, Error> {
        match change {
            ProfileChange::Create(draft) => {
                self.create(draft).await.map_err(|e| denied(e, Action::Modify))
            }
            ProfileChange::Update { original, draft } => {
                let old = original.draft();
                let opened = original.raw.0.downcast_ref::<OpenProfile>();
                let (Some(opened), Some(old)) = (opened, old) else {
                    return Err(SaveError::UnsupportedType(original.kind().to_string()).into());
                };
                let settings = &opened.settings;
                let edits = match (&old.config, &draft.config) {
                    (Config::WireGuard(from), Config::WireGuard(to)) => {
                        wireguard::edits(settings, (&old, from), (draft, to))
                    }
                    (Config::OpenVpn(from), Config::OpenVpn(to)) => {
                        openvpn::edits((&old, from), (draft, to))
                    }
                    _ => return Err(SaveError::InvalidEdit(t!("type-cannot-change")).into()),
                };
                let verification = if edits.is_empty() {
                    Verification::Exact
                } else {
                    let result = self.apply(opened, &edits).await;
                    result.map_err(|e| denied(e.into(), Action::Modify))?
                };
                Ok(Saved { id: original.id.clone(), verification })
            }
        }
    }

    async fn delete(&self, id: &ProfileId) -> Result<(), Error> {
        let service = self.settings_service().await?;
        let path = service.get_connection_by_uuid(&id.0).await.map_err(failure)?;
        let result = self.proxy(&path).await?.delete().await;
        result.map_err(|e| denied(failure(e), Action::Modify))?;
        if let Some(folder) = key_files::of_profile(&id.0)
            && !self.any_profile_uses(&folder).await
        {
            key_files::remove_folder(&folder);
        }
        Ok(())
    }

    async fn up(&self, id: &ProfileId) -> Result<(), Error> {
        let service = self.settings_service().await?;
        let path = service.get_connection_by_uuid(&id.0).await.map_err(failure)?;
        let plugins = plugins::can_tell().then(plugins::installed);
        if let Some(ProfileEntry { problem: Some(problem), .. }) =
            self.entry(path.clone(), plugins.as_ref()).await?
        {
            return Err(Error::Unavailable(problem));
        }
        if self.active_with(id).await?.is_some_and(|active| active.state() == ACTIVATED) {
            return Ok(());
        }
        if let Ok(opened) = self.open(&id.0).await {
            self.protect_answers(&opened).await;
        }
        self.refusals.take(&id.0);
        self.activate_and_wait(&path).await.map_err(|e| match (e, self.refusals.take(&id.0)) {
            (Error::ConnectFailed(_), Some(reason)) => Error::ConnectFailed(reason),
            (e, _) => denied(e, Action::Control),
        })?;

        // NetworkManager says that it is up shortly before it shows the addresses. A
        // connection can also have none, so this is no failure.
        let addresses = async {
            while let Ok(Some(active)) = self.active_with(id).await {
                let nets = self.nets(&active.properties).await;
                let link_local = |ip| matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local());
                if nets.iter().any(|(_, net)| !link_local(net.addr())) {
                    break;
                }
                tokio::time::sleep(POLL).await;
            }
        };
        let _ = tokio::time::timeout(ADDRESS_TIMEOUT, addresses).await;
        Ok(())
    }

    async fn down(&self, id: &ProfileId) -> Result<(), Error> {
        let Some(active) = self.active_with(id).await? else {
            // Tells an unknown profile from one that is down already.
            let service = self.settings_service().await?;
            return service.get_connection_by_uuid(&id.0).await.map(drop).map_err(failure);
        };
        let result = self.manager().await?.deactivate_connection(&active.path).await;
        result.map_err(|e| denied(failure(e), Action::Control))?;
        let gone = async {
            while self.active_with(id).await?.is_some_and(|a| a.path == active.path) {
                tokio::time::sleep(POLL).await;
            }
            Ok(())
        };
        tokio::time::timeout(DOWN_TIMEOUT, gone)
            .await
            .unwrap_or_else(|_| Err(SaveError::Backend(t!("reason-timeout")).into()))
    }

    async fn statuses(&self) -> Result<HashMap<ProfileId, Status>, Error> {
        let active = self.active().await?;
        let statuses = active.iter().filter_map(|active| {
            let kind = string(&active.properties, "Type")?;
            let id = ProfileId(string(&active.properties, "Uuid")?.to_owned());
            matches!(kind, "wireguard" | "vpn")
                .then(|| async move { (id, self.status_of(active).await) })
        });
        Ok(join_all(statuses).await.into_iter().collect())
    }

    async fn local_networks(&self) -> Result<Vec<LocalNetwork>, Error> {
        let devices = self.manager().await?.devices().await.map_err(failure)?;
        let networks = devices.into_iter().map(|path| async move {
            let device = self.properties(&path, "Device").await.ok()?;
            let kind = device.get("DeviceType").and_then(|kind| kind.downcast_ref::<u32>().ok());
            if kind.is_none_or(|kind| NOT_LOCAL.contains(&kind)) {
                return None;
            }
            let interface = string(&device, "Interface")?.to_owned();
            let nets = self.nets(&device).await.into_iter().map(|(_, net)| net);
            let local = |net: &IpNet| match net.addr() {
                IpAddr::V6(address) if address.is_unicast_link_local() => false,
                _ => net.prefix_len() < net.max_prefix_len(),
            };
            let nets = nets.filter(local);
            Some(
                nets.map(|net| LocalNetwork { interface: interface.clone(), net })
                    .collect::<Vec<_>>(),
            )
        });
        Ok(join_all(networks).await.into_iter().flatten().flatten().collect())
    }

    async fn permission(&self, action: Action) -> Result<Permission, Error> {
        let permissions = self.manager().await?.get_permissions().await.map_err(failure)?;
        Ok(match permissions.get(polkit_action(action)).map(String::as_str) {
            Some("yes") => Permission::Granted,
            Some("no") => Permission::Denied,
            _ => Permission::Ask,
        })
    }

    async fn secret_requests(
        &self,
        only: Option<&ProfileId>,
    ) -> Result<BoxStream<'static, SecretRequest>, Error> {
        let only = only.map(|id| id.0.clone());
        let requests = agent::start(&self.bus, only, self.refusals.clone()).await;
        let requests = requests.map_err(failure)?;
        Ok(futures_util::stream::unfold(requests, |mut requests| async {
            requests.recv().await.map(|request| (request, requests))
        })
        .boxed())
    }

    async fn changes(&self) -> Result<BoxStream<'static, ()>, Error> {
        let from_nm = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(NM)
            .path_namespace(NM_PATH)
            .build()
            .map_err(failure)?;
        let restarts = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender("org.freedesktop.DBus")
            .member("NameOwnerChanged")
            .arg(0, NM)
            .build()
            .map_err(failure)?;
        let from_nm =
            MessageStream::for_match_rule(from_nm, &self.bus, None).await.map_err(failure)?;
        let restarts =
            MessageStream::for_match_rule(restarts, &self.bus, None).await.map_err(failure)?;
        let relevant = from_nm.filter_map(|message| async {
            let message = message.ok()?;
            let header = message.header();
            let path = header.path()?.as_str();
            // Not the devices, whose access points and counters change all the time.
            let below = path.strip_prefix(NM_PATH)?;
            (below.is_empty()
                || below.starts_with("/Settings")
                || below.starts_with("/ActiveConnection"))
            .then_some(())
        });
        let mut signals = futures_util::stream::select(relevant, restarts.map(drop)).boxed();

        // The whole connection stops when one of its streams is full. So the signals are
        // read here, however busy the receiver is, and it finds at most one change waiting.
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = sender.closed() => break,
                    signal = signals.next() => match signal {
                        Some(()) => drop(sender.try_send(())),
                        None => break,
                    },
                }
            }
        });
        Ok(futures_util::stream::unfold(receiver, |mut receiver| async {
            receiver.recv().await.map(|()| ((), receiver))
        })
        .boxed())
    }
}

fn to_entry(
    path: OwnedObjectPath,
    settings: Settings,
    external: bool,
    plugins: Option<&HashSet<String>>,
) -> Option<ProfileEntry> {
    let text = |section, key| settings.get_str(section, key).unwrap_or_default().to_owned();
    let mut problem = None;
    let profile = match settings.get_str("connection", "type")? {
        "wireguard" => match wireguard::from_settings(&settings) {
            Some(wireguard) if !external => Profile::WireGuard(wireguard),
            _ => {
                problem = external.then(|| t!("made-by-another-program"));
                Profile::Other { kind: Kind::WireGuard, gateway: None, user: None }
            }
        },
        "vpn" => {
            let service = text("vpn", "service-type");
            if plugins.is_some_and(|installed| !installed.contains(&service)) {
                problem = Some(plugins::missing(&service));
            }
            let (kind, gateway) = match service.rsplit('.').next().unwrap_or_default() {
                "openvpn" => (Kind::OpenVpn, "remote"),
                "openconnect" => (Kind::OpenConnect, "gateway"),
                "strongswan" => (Kind::Ikev2, "address"),
                other => (Kind::Other(other.to_owned()), "gateway"),
            };
            let data = settings.string_map("vpn", "data");
            let user = data.get("username").or_else(|| data.get("user")).cloned();
            let openvpn = (kind == Kind::OpenVpn).then(|| openvpn::from_settings(&settings, false));
            match openvpn.flatten() {
                Some(profile) => Profile::OpenVpn(profile.into()),
                None => Profile::Other { kind, gateway: data.get(gateway).cloned(), user },
            }
        }
        _ => return None,
    };
    let autoconnect = settings.get("connection", "autoconnect");
    Some(ProfileEntry {
        id: ProfileId(text("connection", "uuid")),
        name: text("connection", "id"),
        autoconnect: autoconnect.and_then(|value| value.downcast_ref().ok()).unwrap_or(true),
        profile,
        problem,
        raw: RawSettings(Arc::new(OpenProfile { path, settings })),
    })
}

/// Removes settings that the installed plugin does not know, and returns their names.
fn leave_out_unknown(settings: &mut Settings) -> Vec<String> {
    let data = settings.string_map("vpn", "data");
    let mut unknown = plugins::unknown_settings(openvpn::SERVICE, data.keys());
    for key in &unknown {
        let removed = Edit::UnsetVpnData { key: key.clone() }.apply(settings);
        removed.expect("a single entry can be removed");
    }
    // Where the plugin does not know this one, there is nothing to protect.
    unknown.retain(|key| key != openvpn::ANSWER_FLAGS);
    unknown.into_iter().map(|key| format!("vpn.data.{key}")).collect()
}

/// NetworkManager updates its own counters only if somebody asks it to.
fn traffic(interface: &str) -> Option<Traffic> {
    // It becomes part of a path.
    if !is_interface_name(interface) {
        return None;
    }
    let counter = |name| {
        let path = format!("/sys/class/net/{interface}/statistics/{name}");
        std::fs::read_to_string(path).ok()?.trim().parse().ok()
    };
    Some(Traffic { received: counter("rx_bytes")?, sent: counter("tx_bytes")? })
}

fn object_path(value: Option<&OwnedVariant>) -> Option<OwnedObjectPath> {
    let path = OwnedObjectPath::try_from(value?.clone()).ok()?;
    (path.as_str() != "/").then_some(path)
}

fn polkit_action(action: Action) -> &'static str {
    match action {
        Action::Modify => "org.freedesktop.NetworkManager.settings.modify.system",
        Action::Control => "org.freedesktop.NetworkManager.network-control",
    }
}

/// Adds which polkit action was refused.
fn denied(e: Error, action: Action) -> Error {
    match e {
        Error::Profile(SaveError::NotAuthorised(detail)) => {
            let detail = t!("polkit-refused", detail = detail, action = polkit_action(action));
            SaveError::NotAuthorised(detail).into()
        }
        other => other,
    }
}

/// NMActiveConnectionStateReason
fn failure_reason(reason: u32) -> String {
    match reason {
        2 | 3 => t!("reason-disconnected"),
        5 => t!("reason-address"),
        6 | 7 => t!("reason-timeout"),
        8 => t!("reason-service"),
        9 => t!("reason-no-secrets"),
        10 => t!("reason-login"),
        11 => t!("reason-deleted"),
        13 | 14 => t!("reason-device"),
        0 | 1 => t!("reason-unknown"),
        _ => t!("reason-other", number = reason),
    }
}

/// Tells a missing daemon from an error that it reports.
pub(crate) fn failure(e: impl Into<zbus::Error>) -> Error {
    let e = e.into();
    let absent = match &e {
        zbus::Error::InputOutput(_) => true,
        zbus::Error::FDO(e) => matches!(
            **e,
            zbus::fdo::Error::ServiceUnknown(_)
                | zbus::fdo::Error::NameHasNoOwner(_)
                | zbus::fdo::Error::Disconnected(_)
                | zbus::fdo::Error::NoServer(_)
        ),
        _ => false,
    };
    if absent { Error::Unavailable(t!("no-networkmanager")) } else { error(e).into() }
}
