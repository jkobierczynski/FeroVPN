use std::collections::BTreeMap;
use std::fmt;

use ferovpn_core::SaveError;
use zbus::wire::OwnedVariant;

use crate::settings::{
    FLAG_AGENT_OWNED, FLAG_NOT_REQUIRED, FLAG_NOT_SAVED, Section, Settings, owned, public_key,
};

/// One change the user made. Everything not named by an edit is left alone.
///
/// `Debug` prints the name of the setting only, because the value may be a secret.
#[derive(Clone, PartialEq)]
pub enum Edit {
    Set {
        section: String,
        key: String,
        value: OwnedVariant,
    },
    Unset {
        section: String,
        key: String,
    },
    SetVpnData {
        key: String,
        value: String,
    },
    UnsetVpnData {
        key: String,
    },
    SetVpnSecret {
        key: String,
        value: String,
    },
    UnsetVpnSecret {
        key: String,
    },
    SetPeer {
        public_key: String,
        key: String,
        value: OwnedVariant,
    },
    UnsetPeer {
        public_key: String,
        key: String,
    },
    AddPeer {
        public_key: String,
        peer: BTreeMap<String, OwnedVariant>,
    },
    RemovePeer {
        public_key: String,
    },
    /// Gives peers another public key and keeps everything else they have. All at
    /// once, so that two peers can swap their keys.
    RenamePeers {
        new_keys: BTreeMap<String, String>,
    },
}

impl fmt::Debug for Edit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Edit({})", self.target())
    }
}

/// Settings that NetworkManager keeps in an old and a new form.
///
/// It sends both and, on an update that contains both, believes the **old** one.
/// An edit to the new form is therefore ignored unless the old one is removed.
/// The gateway counts, because the old address form contains it.
const OLD_FORMS: [(&str, &str); 5] = [
    ("address-data", "addresses"),
    ("gateway", "addresses"),
    ("route-data", "routes"),
    ("dns-data", "dns"),
    // NetworkManager before 1.42 has `dns` only, so that one may be edited too.
    ("dns", "dns-data"),
];

impl Edit {
    /// The changed setting, as [`Settings::diff`] names it.
    pub(crate) fn target(&self) -> String {
        match self {
            Edit::Set { section, key, .. } | Edit::Unset { section, key } => {
                format!("{section}.{key}")
            }
            Edit::SetVpnData { key, .. } | Edit::UnsetVpnData { key } => format!("vpn.data.{key}"),
            Edit::SetVpnSecret { key, .. } | Edit::UnsetVpnSecret { key } => {
                format!("vpn.secrets.{key}")
            }
            Edit::SetPeer { public_key, key, .. } | Edit::UnsetPeer { public_key, key } => {
                format!("wireguard.peers[{public_key}].{key}")
            }
            Edit::AddPeer { public_key, .. } | Edit::RemovePeer { public_key } => {
                format!("wireguard.peers[{public_key}]")
            }
            Edit::RenamePeers { .. } => "wireguard.peers".to_owned(),
        }
    }

    /// The other form of the changed setting, which the edit removes.
    pub(crate) fn replaced_form(&self) -> Option<String> {
        let (section, key) = self.plain_target()?;
        Some(format!("{section}.{}", other_form(section, key)?))
    }

    fn plain_target(&self) -> Option<(&str, &str)> {
        match self {
            Edit::Set { section, key, .. } | Edit::Unset { section, key } => Some((section, key)),
            _ => None,
        }
    }

    pub(crate) fn apply(&self, settings: &mut Settings) -> Result<(), SaveError> {
        if let Some((section, key)) = self.plain_target() {
            check_plain_target(section, key)?;
            if let Some(other) = other_form(section, key) {
                settings.section_mut(section).remove(other);
            }
        }
        match self {
            Edit::Set { section, key, value } => {
                settings.section_mut(section).insert(key.clone(), value.clone());
            }
            Edit::Unset { section, key } => {
                settings.section_mut(section).remove(key);
            }
            Edit::SetVpnData { key, value } => {
                edit_vpn(settings, "data", |map| map.insert(key.clone(), value.clone()));
            }
            Edit::UnsetVpnData { key } => {
                edit_vpn(settings, "data", |map| map.remove(key));
            }
            Edit::SetVpnSecret { key, value } => {
                edit_vpn(settings, "secrets", |map| map.insert(key.clone(), value.clone()));
            }
            Edit::UnsetVpnSecret { key } => {
                edit_vpn(settings, "secrets", |map| map.remove(key));
            }
            Edit::SetPeer { public_key, key, value } => {
                edit_peer(settings, public_key, |peer| peer.insert(key.clone(), value.clone()))?;
            }
            Edit::UnsetPeer { public_key, key } => {
                edit_peer(settings, public_key, |peer| peer.remove(key))?;
            }
            Edit::AddPeer { public_key: id, peer } => {
                let mut peers = settings.peers();
                if peers.iter().any(|peer| public_key(peer).as_ref() == Some(id)) {
                    return Err(SaveError::InvalidEdit(format!("there already is a peer {id}")));
                }
                let mut peer = peer.clone();
                peer.insert("public-key".to_owned(), owned(id.clone()));
                peers.push(peer);
                settings.set_peers(peers);
            }
            Edit::RemovePeer { public_key: id } => {
                let mut peers = settings.peers();
                peers.retain(|peer| public_key(peer).as_ref() != Some(id));
                settings.set_peers(peers);
            }
            Edit::RenamePeers { new_keys } => {
                let mut peers = settings.peers();
                for peer in &mut peers {
                    if let Some(new) = public_key(peer).and_then(|old| new_keys.get(&old)) {
                        peer.insert("public-key".to_owned(), owned(new.clone()));
                    }
                }
                settings.set_peers(peers);
            }
        }
        Ok(())
    }
}

fn check_plain_target(section: &str, key: &str) -> Result<(), SaveError> {
    let reason = match (section, key) {
        ("vpn", "data" | "secrets") | ("wireguard", "peers") => {
            "would replace all its entries at once; edit a single entry"
        }
        ("ipv4" | "ipv6", "addresses" | "routes") => {
            "is an outdated form; edit address-data or route-data"
        }
        _ => return Ok(()),
    };
    Err(SaveError::InvalidEdit(format!("{section}.{key} {reason}")))
}

fn other_form(section: &str, key: &str) -> Option<&'static str> {
    if !matches!(section, "ipv4" | "ipv6") {
        return None;
    }
    OLD_FORMS.iter().find(|(new, _)| *new == key).map(|(_, old)| *old)
}

fn edit_vpn<R>(
    settings: &mut Settings,
    key: &str,
    change: impl FnOnce(&mut BTreeMap<String, String>) -> R,
) {
    let mut map = settings.string_map("vpn", key);
    change(&mut map);
    settings.section_mut("vpn").insert(key.to_owned(), map.into());
}

fn edit_peer<R>(
    settings: &mut Settings,
    id: &str,
    change: impl FnOnce(&mut Section) -> R,
) -> Result<(), SaveError> {
    let mut peers = settings.peers();
    let peer = peers
        .iter_mut()
        .find(|peer| public_key(peer).as_deref() == Some(id))
        .ok_or_else(|| SaveError::InvalidEdit(format!("there is no peer {id}")))?;
    change(peer);
    settings.set_peers(peers);
    Ok(())
}

/// Builds the full profile to write: current settings, current secrets, then the edits.
pub(crate) fn merge(
    current: &Settings,
    secrets: &Settings,
    edits: &[Edit],
) -> Result<Settings, SaveError> {
    let mut merged = with_secrets(current, secrets)?;
    for edit in edits {
        edit.apply(&mut merged)?;
    }
    let missing = missing_secrets(&merged);
    if !missing.is_empty() {
        return Err(SaveError::SecretsUnreadable(missing.join(", ")));
    }
    Ok(merged)
}

/// Puts the answer of `GetSecrets` back into the settings it was left out of.
pub(crate) fn with_secrets(settings: &Settings, secrets: &Settings) -> Result<Settings, SaveError> {
    let mut merged = settings.clone();
    for (section, keys) in &secrets.0 {
        for (key, value) in keys {
            if (section.as_str(), key.as_str()) != ("wireguard", "peers") {
                merged.section_mut(section).entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
    }

    // Secret peers hold only a public key and a preshared key, so replacing the
    // list would drop endpoints and allowed IPs.
    let secret_peers = secrets.peers();
    if !secret_peers.is_empty() {
        let mut peers = merged.peers();
        for secret in secret_peers {
            let id = public_key(&secret);
            let Some(peer) = peers.iter_mut().find(|peer| public_key(peer) == id) else {
                return Err(SaveError::Conflict { changed: vec!["wireguard.peers".into()] });
            };
            for (key, value) in secret {
                peer.entry(key).or_insert(value);
            }
        }
        merged.set_peers(peers);
    }
    Ok(merged)
}

/// Secrets that the flags say should exist but that were not returned.
///
/// NetworkManager leaves out a keyring-owned secret without an error when no agent
/// is running. A system-stored VPN secret that is missing was never set: plugins
/// write its flags anyway, and `GetSecrets` fails if it cannot read one.
fn missing_secrets(settings: &Settings) -> Vec<String> {
    let mut missing = Vec::new();

    let secrets = settings.string_map("vpn", "secrets");
    for (key, flags) in settings.string_map("vpn", "data") {
        let Some(name) = key.strip_suffix("-flags") else {
            continue;
        };
        let flags: u32 = flags.parse().unwrap_or(0);
        let kept_by_agent = flags & FLAG_AGENT_OWNED != 0;
        if kept_by_agent && is_expected(flags) && !secrets.contains_key(name) {
            missing.push(format!("vpn.secrets.{name}"));
        }
    }

    if let Some(wireguard) = settings.0.get("wireguard") {
        let flags = flags(wireguard, "private-key-flags").unwrap_or(0);
        if is_expected(flags) && !wireguard.contains_key("private-key") {
            missing.push("wireguard.private-key".into());
        }
    }
    for peer in settings.peers() {
        // Without flags, the peer has no preshared key.
        let expected = flags(&peer, "preshared-key-flags").is_some_and(is_expected);
        if expected && !peer.contains_key("preshared-key") {
            let id = public_key(&peer).unwrap_or_default();
            missing.push(format!("wireguard.peers[{id}].preshared-key"));
        }
    }
    missing
}

/// Drops secrets that NetworkManager is told not to keep, before comparing.
pub(crate) fn without_unsaved_secrets(settings: &Settings) -> Settings {
    let mut settings = settings.clone();
    let not_saved = |flags: Option<u32>| flags.is_some_and(|f| f & FLAG_NOT_SAVED != 0);

    let data = settings.string_map("vpn", "data");
    if settings.get("vpn", "secrets").is_some() {
        edit_vpn(&mut settings, "secrets", |secrets| {
            secrets.retain(|name, _| {
                !not_saved(data.get(&format!("{name}-flags")).and_then(|f| f.parse().ok()))
            });
        });
    }
    if let Some(wireguard) = settings.0.get_mut("wireguard")
        && not_saved(flags(wireguard, "private-key-flags"))
    {
        wireguard.remove("private-key");
    }
    let mut peers = settings.peers();
    if !peers.is_empty() {
        for peer in &mut peers {
            if not_saved(flags(peer, "preshared-key-flags")) {
                peer.remove("preshared-key");
            }
        }
        settings.set_peers(peers);
    }
    settings
}

fn is_expected(flags: u32) -> bool {
    flags & (FLAG_NOT_SAVED | FLAG_NOT_REQUIRED) == 0
}

fn flags(section: &Section, key: &str) -> Option<u32> {
    section.get(key)?.downcast_ref().ok()
}

/// Shorthands for the common value types.
impl Edit {
    pub fn set_str(section: &str, key: &str, value: &str) -> Edit {
        Edit::Set { section: section.into(), key: key.into(), value: owned(value.into()) }
    }
}
