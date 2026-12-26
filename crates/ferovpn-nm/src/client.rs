use std::collections::HashMap;

use ferovpn_core::{SaveError, Verification};
use zbus::wire::{OwnedObjectPath, OwnedVariant, Variant};
use zbus::{Connection, DBusError};

use crate::edit::{Edit, merge, with_secrets, without_unsaved_secrets};
use crate::settings::Settings;

/// Do not apply the change to a running connection.
const UPDATE_NO_REAPPLY: u32 = 0x40;
/// Without this, saving an inactive autoconnect profile may bring it up.
const UPDATE_BLOCK_AUTOCONNECT: u32 = 0x20;

/// How often to read a profile that keeps changing before giving up.
const READ_ATTEMPTS: usize = 3;

/// Changes when a profile is activated, so it says nothing about edits.
const TIMESTAMP: &str = "connection.timestamp";

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager"
)]
trait Manager {
    #[zbus(property(emits_changed_signal = "false"))]
    fn active_connections(&self) -> zbus::Result<Vec<OwnedObjectPath>>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Connection.Active",
    default_service = "org.freedesktop.NetworkManager"
)]
trait ActiveConnection {
    #[zbus(property(emits_changed_signal = "false"))]
    fn connection(&self) -> zbus::Result<OwnedObjectPath>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Settings",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager/Settings"
)]
trait SettingsService {
    fn get_connection_by_uuid(&self, uuid: &str) -> zbus::Result<OwnedObjectPath>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Settings.Connection",
    default_service = "org.freedesktop.NetworkManager"
)]
trait SettingsConnection {
    fn get_settings(&self) -> zbus::Result<Settings>;
    fn get_secrets(&self, setting_name: &str) -> zbus::Result<Settings>;
    fn update2(
        &self,
        settings: &Settings,
        flags: u32,
        args: HashMap<&str, Variant<'_>>,
    ) -> zbus::Result<HashMap<String, OwnedVariant>>;

    #[zbus(property(emits_changed_signal = "false"))]
    fn version_id(&self) -> zbus::Result<u64>;
}

/// A connection to the NetworkManager daemon.
#[derive(Debug, Clone)]
pub struct NetworkManager {
    pub(crate) bus: Connection,
}

/// A profile as it was when the user started editing it.
#[derive(Debug, Clone)]
pub struct OpenProfile {
    pub(crate) path: OwnedObjectPath,
    settings: Settings,
}

impl OpenProfile {
    pub fn settings(&self) -> &Settings {
        &self.settings
    }
}

impl NetworkManager {
    pub async fn system() -> zbus::Result<Self> {
        Ok(Self::new(Connection::system().await?))
    }

    pub fn new(bus: Connection) -> Self {
        Self { bus }
    }

    /// Reads a profile for editing. Secrets are not read yet.
    pub async fn open(&self, uuid: &str) -> Result<OpenProfile, SaveError> {
        let service = SettingsServiceProxy::new(&self.bus).await.map_err(error)?;
        let path = service.get_connection_by_uuid(uuid).await.map_err(error)?;
        let settings = self.proxy(&path).await?.get_settings().await.map_err(error)?;
        secret_section(&settings)?;
        Ok(OpenProfile { path, settings })
    }

    /// Writes `edits` and nothing else, then reads the profile back.
    ///
    /// Fails without writing if the profile changed since it was opened or if a
    /// stored secret cannot be read.
    pub async fn save(
        &self,
        opened: &OpenProfile,
        edits: &[Edit],
    ) -> Result<Verification, SaveError> {
        let proxy = self.proxy(&opened.path).await?;

        let mut flags = UPDATE_NO_REAPPLY;
        if !self.is_active(&opened.path).await? {
            flags |= UPDATE_BLOCK_AUTOCONNECT;
        }

        let Current { settings, secrets, version } = read_all(&proxy).await?;
        let mut changed = opened.settings.diff(&settings);
        changed.remove(TIMESTAMP);
        if !changed.is_empty() {
            return Err(SaveError::Conflict { changed: changed.into_iter().collect() });
        }
        let merged = merge(&settings, &secrets, edits)?;

        // The daemon refuses the update if the version is no longer the current one.
        let args = version.map(|v| ("version-id", Variant::from(v))).into_iter().collect();
        proxy.update2(&merged, flags, args).await.map_err(error)?;

        Ok(verify(&proxy, &settings, &merged, edits).await)
    }

    async fn proxy(
        &self,
        path: &OwnedObjectPath,
    ) -> Result<SettingsConnectionProxy<'_>, SaveError> {
        SettingsConnectionProxy::new(&self.bus, path.clone()).await.map_err(error)
    }

    async fn is_active(&self, path: &OwnedObjectPath) -> Result<bool, SaveError> {
        let manager = ManagerProxy::new(&self.bus).await.map_err(error)?;
        for active in manager.active_connections().await.map_err(error)? {
            let active = ActiveConnectionProxy::new(&self.bus, active).await.map_err(error)?;
            // One that disappears while we look is not active.
            if active.connection().await.is_ok_and(|profile| profile == *path) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Settings and secrets that belong together.
struct Current {
    settings: Settings,
    secrets: Settings,
    /// Only NetworkManager 1.44 and later have versions.
    version: Option<u64>,
}

/// Reads the settings and secrets, again if another program wrote in between.
async fn read_all(proxy: &SettingsConnectionProxy<'_>) -> Result<Current, SaveError> {
    for _ in 0..READ_ATTEMPTS {
        let before = proxy.version_id().await.ok();
        let settings = proxy.get_settings().await.map_err(error)?;
        let secrets = read_secrets(proxy, &settings).await?;
        let version = proxy.version_id().await.ok();

        // Reading secrets raises the version by one, just as a write does.
        let undisturbed = match (before, version) {
            (Some(before), Some(after)) => after <= before + 1,
            _ => true,
        };
        if undisturbed && proxy.get_settings().await.map_err(error)? == settings {
            return Ok(Current { settings, secrets, version });
        }
    }
    Err(SaveError::Conflict { changed: Vec::new() })
}

async fn read_secrets(
    proxy: &SettingsConnectionProxy<'_>,
    settings: &Settings,
) -> Result<Settings, SaveError> {
    proxy.get_secrets(secret_section(settings)?).await.map_err(|e| match error(e) {
        SaveError::Backend(reason) => SaveError::SecretsUnreadable(reason),
        other => other,
    })
}

/// The one section of a VPN profile that can hold secrets.
fn secret_section(settings: &Settings) -> Result<&'static str, SaveError> {
    match settings.get_str("connection", "type") {
        Some("vpn") => Ok("vpn"),
        Some("wireguard") => Ok("wireguard"),
        other => Err(SaveError::UnsupportedType(other.unwrap_or("unknown").to_owned())),
    }
}

/// Compares what is stored now with what was sent.
///
/// NetworkManager can accept an update and still store something else. Ubuntu's
/// version, for one, drops the `user` section when it writes to Netplan.
async fn verify(
    proxy: &SettingsConnectionProxy<'_>,
    before: &Settings,
    sent: &Settings,
    edits: &[Edit],
) -> Verification {
    let stored = async {
        let Current { settings, secrets, .. } = read_all(proxy).await?;
        with_secrets(&settings, &secrets)
    };
    let stored = match stored.await {
        Ok(stored) => without_unsaved_secrets(&stored),
        Err(e) => return Verification::Unavailable(e.to_string()),
    };

    let mut differences = without_unsaved_secrets(sent).diff(&stored);
    differences.remove(TIMESTAMP);
    let names = |settings| Settings::default().diff(settings);
    let (names_before, names_after) = (names(before), names(&stored));
    for edit in edits {
        // The daemon derives the other form again from the one that was sent.
        if let Some(form) = edit.replaced_form() {
            differences.remove(&form);
        }
        // It leaves out settings that have their default value, so a setting that
        // disappears was reset. One that never appears was refused.
        let target = edit.target();
        if names_before.contains(&target) && !names_after.contains(&target) {
            differences.remove(&target);
        }
    }
    if differences.is_empty() {
        Verification::Exact
    } else {
        Verification::Differs(differences.into_iter().collect())
    }
}

fn error(e: zbus::Error) -> SaveError {
    let (name, detail) = match &e {
        zbus::Error::MethodError(name, detail, _) => (name.to_string(), detail.clone()),
        // The errors that D-Bus itself defines arrive separately.
        zbus::Error::FDO(e) => (e.name().to_string(), e.description().map(str::to_owned)),
        _ => return SaveError::Backend(e.to_string()),
    };
    let detail = detail.unwrap_or_else(|| name.clone());
    match name.rsplit('.').next().unwrap_or_default() {
        "PermissionDenied" | "AccessDenied" | "NotAuthorized" => SaveError::NotAuthorised(detail),
        "VersionIdMismatch" => SaveError::Conflict { changed: Vec::new() },
        "InvalidConnection" | "UnknownObject" | "UnknownMethod" => SaveError::NotFound,
        _ => SaveError::Backend(detail),
    }
}
