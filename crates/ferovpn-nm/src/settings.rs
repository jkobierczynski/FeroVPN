use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use zbus::wire::{Array, OwnedVariant, Type, Variant};

pub(crate) const FLAG_AGENT_OWNED: u32 = 1;
pub(crate) const FLAG_NOT_SAVED: u32 = 2;
pub(crate) const FLAG_NOT_REQUIRED: u32 = 4;

pub(crate) type Section = BTreeMap<String, OwnedVariant>;
pub(crate) type StringMap = BTreeMap<String, String>;

/// Map-valued settings whose entries are independent of each other.
const STRING_MAPS: [(&str, &str); 3] = [("vpn", "data"), ("vpn", "secrets"), ("user", "data")];

/// A connection as NetworkManager sends it: sections of keys, D-Bus type `a{sa{sv}}`.
///
/// Values keep their D-Bus type, so keys FeroVPN has never heard of survive
/// unchanged. `Debug` prints names only, because the values may be secrets.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize, Type)]
#[serde(transparent)]
#[zbus(signature = "a{sa{sv}}")]
pub struct Settings(pub BTreeMap<String, BTreeMap<String, OwnedVariant>>);

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.leaves().keys()).finish()
    }
}

impl Settings {
    pub fn get(&self, section: &str, key: &str) -> Option<&OwnedVariant> {
        self.0.get(section)?.get(key)
    }

    pub fn get_str(&self, section: &str, key: &str) -> Option<&str> {
        self.get(section, key)?.downcast_ref().ok()
    }

    /// The names of every setting that is missing, added or different in `other`.
    pub fn diff(&self, other: &Settings) -> BTreeSet<String> {
        let (a, b) = (self.leaves(), other.leaves());
        a.keys().chain(b.keys()).filter(|name| a.get(*name) != b.get(*name)).cloned().collect()
    }

    pub(crate) fn section_mut(&mut self, section: &str) -> &mut Section {
        self.0.entry(section.to_owned()).or_default()
    }

    pub(crate) fn string_map(&self, section: &str, key: &str) -> StringMap {
        self.get(section, key).and_then(|v| StringMap::try_from(v.clone()).ok()).unwrap_or_default()
    }

    /// WireGuard peers, in order.
    pub(crate) fn peers(&self) -> Vec<Section> {
        match self.get("wireguard", "peers").map(|v| &**v) {
            Some(Variant::Array(peers)) => peers.inner().iter().filter_map(to_section).collect(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn set_peers(&mut self, peers: Vec<Section>) {
        let mut array = Array::new(Section::SIGNATURE);
        for peer in peers {
            array
                .append(Variant::from(OwnedVariant::from(peer)))
                .expect("every peer has the type a{sv}");
        }
        let array = OwnedVariant::try_from(Variant::Array(array)).expect("peers hold no fds");
        self.section_mut("wireguard").insert("peers".into(), array);
    }

    /// Every setting under its own name, with maps and peers taken apart so that a
    /// difference is reported as `vpn.data.remote` rather than `vpn.data`.
    fn leaves(&self) -> BTreeMap<String, Option<OwnedVariant>> {
        let mut leaves = BTreeMap::new();
        for (section, keys) in &self.0 {
            leaves.insert(section.clone(), None);
            for (key, value) in keys {
                let name = format!("{section}.{key}");
                if STRING_MAPS.contains(&(section, key)) {
                    for (entry, value) in self.string_map(section, key) {
                        leaves.insert(format!("{name}.{entry}"), Some(owned(value)));
                    }
                } else if (section.as_str(), key.as_str()) == ("wireguard", "peers") {
                    for (index, peer) in self.peers().into_iter().enumerate() {
                        let id = public_key(&peer).unwrap_or_else(|| index.to_string());
                        for (field, value) in peer {
                            leaves.insert(format!("{name}[{id}].{field}"), Some(value));
                        }
                    }
                } else {
                    leaves.insert(name, Some(value.clone()));
                }
            }
        }
        leaves
    }
}

pub(crate) fn owned(value: String) -> OwnedVariant {
    OwnedVariant::try_from(Variant::from(value)).expect("a string holds no fds")
}

pub(crate) fn public_key(peer: &Section) -> Option<String> {
    let key: &str = peer.get("public-key")?.downcast_ref().ok()?;
    Some(key.to_owned())
}

fn to_section(value: &Variant<'_>) -> Option<Section> {
    let Variant::Dict(dict) = value else {
        return None;
    };
    dict.iter()
        .map(|(key, value)| {
            let value = match value {
                Variant::Variant(inner) => inner,
                other => other,
            };
            Some((key.downcast_ref::<String>().ok()?, value.try_to_owned().ok()?))
        })
        .collect()
}
