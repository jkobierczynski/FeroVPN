//! What a backend knows about profiles and connections.

use std::any::Any;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;

use crate::wireguard::WgProfile;

/// The backend's own identifier: for NetworkManager, the UUID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProfileId(pub String);

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone)]
pub struct ProfileEntry {
    pub id: ProfileId,
    pub name: String,
    pub autoconnect: bool,
    pub profile: Profile,
    /// Why this profile cannot be used, such as a missing plugin.
    pub problem: Option<String>,
    pub raw: RawSettings,
}

/// Everything the backend returned, untouched. Only the backend looks inside.
#[derive(Clone)]
pub struct RawSettings(pub Arc<dyn Any + Send + Sync>);

impl fmt::Debug for RawSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RawSettings")
    }
}

#[derive(Debug, Clone)]
pub enum Profile {
    WireGuard(WgProfile),
    /// Listed and connectable, not editable.
    Other {
        kind: Kind,
        gateway: Option<String>,
        user: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    WireGuard,
    OpenVpn,
    OpenConnect,
    Ikev2,
    Other(String),
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Kind::WireGuard => "WireGuard",
            Kind::OpenVpn => "OpenVPN",
            Kind::OpenConnect => "OpenConnect",
            Kind::Ikev2 => "IKEv2",
            Kind::Other(name) => name,
        })
    }
}

impl ProfileEntry {
    pub fn kind(&self) -> Kind {
        match &self.profile {
            Profile::WireGuard(_) => Kind::WireGuard,
            Profile::Other { kind, .. } => kind.clone(),
        }
    }

    /// The parts that can be edited, if FeroVPN can edit this type.
    pub fn draft(&self) -> Option<Draft> {
        let Profile::WireGuard(wireguard) = &self.profile else { return None };
        Some(Draft {
            name: self.name.clone(),
            autoconnect: self.autoconnect,
            wireguard: wireguard.clone(),
        })
    }
}

/// A profile as the user wants it to be.
#[derive(Debug, Clone, PartialEq)]
pub struct Draft {
    pub name: String,
    pub autoconnect: bool,
    pub wireguard: WgProfile,
}

#[derive(Debug, Clone)]
pub enum ProfileChange {
    Create(Draft),
    /// `original` is the profile as the user started editing it.
    Update {
        original: Box<ProfileEntry>,
        draft: Draft,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnState {
    #[default]
    Down,
    Connecting,
    Up,
    Disconnecting,
}

#[derive(Debug, Clone, Default)]
pub struct Status {
    pub state: ConnState,
    pub interface: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub traffic: Option<Traffic>,
}

/// Bytes through the interface since it came up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Traffic {
    pub received: u64,
    pub sent: u64,
}

/// A network that this computer is connected to directly.
#[derive(Debug, Clone)]
pub struct LocalNetwork {
    pub interface: String,
    pub net: IpNet,
}
