//! The fields of a WireGuard profile.

use ferovpn_core::check::{Field, Finding, PeerField, free_interface};
use ferovpn_core::key::{PublicKey, SecretKey};
use ferovpn_core::profile::ProfileEntry;
use ferovpn_core::review::join;
use ferovpn_core::t;
use ferovpn_core::wireguard::{
    Secret, WgPeer, WgProfile, items, parse_dns, parse_firewall_mark, parse_keepalive, parse_mtu,
    parse_net, parse_port, parse_public_key, parse_secret_key,
};
use ipnet::IpNet;

use super::super::input::Input;
use super::{Kept, Row, number, parse};

#[derive(Clone, Default)]
struct SecretInput {
    /// Used as long as nothing is typed.
    stored: Secret,
    input: Input,
}

#[derive(Clone, Default)]
struct PeerForm {
    stored_as: Option<PublicKey>,
    public_key: Input,
    endpoint: Input,
    allowed_ips: Input,
    preshared_key: SecretInput,
    keepalive: Input,
}

#[derive(Clone)]
pub struct WgForm {
    interface: Input,
    private_key: SecretInput,
    addresses: Input,
    dns: Input,
    listen_port: Input,
    mtu: Input,
    firewall_mark: Input,
    pub routes: bool,
    peers: Vec<PeerForm>,
}

/// A new key and one empty peer.
pub fn new_profile(entries: &[ProfileEntry]) -> WgProfile {
    WgProfile {
        interface: free_interface("wg0", entries),
        private_key: Secret::Known(SecretKey::generate_private()),
        peers: vec![WgPeer::default()],
        ..WgProfile::default()
    }
}

pub fn uses_advanced(profile: &WgProfile) -> bool {
    profile.listen_port.is_some()
        || profile.mtu.is_some()
        || profile.firewall_mark.is_some()
        || !profile.routes
}

impl WgForm {
    pub fn new(profile: WgProfile) -> Self {
        let dns = profile.dns.iter().map(ToString::to_string);
        let dns: Vec<_> = dns.chain(profile.dns_search.iter().cloned()).collect();
        let peers = profile.peers.into_iter().map(|peer| PeerForm {
            stored_as: peer.stored_as,
            public_key: Input::new(&peer.public_key.map(|k| k.to_string()).unwrap_or_default()),
            endpoint: Input::new(&peer.endpoint.map(|e| e.to_string()).unwrap_or_default()),
            allowed_ips: Input::new(&join(&peer.allowed_ips)),
            preshared_key: SecretInput { stored: peer.preshared_key, input: Input::default() },
            keepalive: number((peer.keepalive != 0).then_some(peer.keepalive.into())),
        });
        Self {
            interface: Input::new(&profile.interface),
            private_key: SecretInput { stored: profile.private_key, input: Input::default() },
            addresses: Input::new(&join(&profile.addresses)),
            dns: Input::new(&dns.join(", ")),
            listen_port: number(profile.listen_port.map(u32::from)),
            mtu: number(profile.mtu),
            firewall_mark: number(profile.firewall_mark),
            routes: profile.routes,
            peers: peers.collect(),
        }
    }

    pub fn rows(&self, advanced: bool) -> Vec<Row> {
        let mut rows = [Field::PrivateKey, Field::Addresses, Field::Dns].map(Row::Text).to_vec();
        rows.push(Row::Autoconnect);
        if advanced {
            let fields = [Field::Interface, Field::ListenPort, Field::Mtu, Field::FirewallMark];
            rows.extend(fields.map(Row::Text));
            rows.push(Row::Routes);
        }
        for index in 0..self.peers.len() {
            let fields = [
                PeerField::PublicKey,
                PeerField::Endpoint,
                PeerField::AllowedIps,
                PeerField::Keepalive,
                PeerField::PresharedKey,
            ];
            rows.extend(fields.map(|field| Row::Text(Field::Peer(index, field))));
        }
        rows
    }

    pub fn input(&self, field: Field) -> Option<&Input> {
        Some(match field {
            Field::Interface => &self.interface,
            Field::PrivateKey => &self.private_key.input,
            Field::Addresses => &self.addresses,
            Field::Dns => &self.dns,
            Field::ListenPort => &self.listen_port,
            Field::Mtu => &self.mtu,
            Field::FirewallMark => &self.firewall_mark,
            Field::Peer(index, field) => {
                let peer = self.peers.get(index)?;
                match field {
                    PeerField::PublicKey => &peer.public_key,
                    PeerField::AllowedIps => &peer.allowed_ips,
                    PeerField::Endpoint => &peer.endpoint,
                    PeerField::PresharedKey => &peer.preshared_key.input,
                    PeerField::Keepalive => &peer.keepalive,
                }
            }
            _ => return None,
        })
    }

    pub fn input_mut(&mut self, field: Field) -> Option<&mut Input> {
        Some(match field {
            Field::Interface => &mut self.interface,
            Field::PrivateKey => &mut self.private_key.input,
            Field::Addresses => &mut self.addresses,
            Field::Dns => &mut self.dns,
            Field::ListenPort => &mut self.listen_port,
            Field::Mtu => &mut self.mtu,
            Field::FirewallMark => &mut self.firewall_mark,
            Field::Peer(index, field) => {
                let peer = self.peers.get_mut(index)?;
                match field {
                    PeerField::PublicKey => &mut peer.public_key,
                    PeerField::AllowedIps => &mut peer.allowed_ips,
                    PeerField::Endpoint => &mut peer.endpoint,
                    PeerField::PresharedKey => &mut peer.preshared_key.input,
                    PeerField::Keepalive => &mut peer.keepalive,
                }
            }
            _ => return None,
        })
    }

    fn secret_mut(&mut self, field: Field) -> Option<&mut SecretInput> {
        match field {
            Field::PrivateKey => Some(&mut self.private_key),
            Field::Peer(index, PeerField::PresharedKey) => {
                Some(&mut self.peers.get_mut(index)?.preshared_key)
            }
            _ => None,
        }
    }

    pub fn kept(&self, field: Field) -> Option<Kept> {
        let secret = match field {
            Field::PrivateKey => &self.private_key,
            Field::Peer(index, PeerField::PresharedKey) => &self.peers.get(index)?.preshared_key,
            _ => return None,
        };
        let text = match (&secret.stored, field) {
            (Secret::None, Field::PrivateKey) => t!("secret-missing"),
            (Secret::None, _) => t!("example-optional"),
            _ => t!("secret-set"),
        };
        Some(Kept { text, masked: true })
    }

    pub fn forget(&mut self, field: Field) {
        if let Some(secret) = self.secret_mut(field) {
            secret.stored = Secret::None;
        }
    }

    pub fn own_public_key(&self) -> Option<PublicKey> {
        if self.private_key.input.is_empty() {
            self.private_key.stored.known().map(SecretKey::public)
        } else {
            self.private_key.input.text().parse::<SecretKey>().ok().map(|key| key.public())
        }
    }

    /// Returns the row to go to.
    pub fn add_peer(&mut self) -> Row {
        self.peers.push(PeerForm::default());
        Row::Text(Field::Peer(self.peers.len() - 1, PeerField::PublicKey))
    }

    /// Removes the peer that `focus` is in, and returns the row to go to.
    pub fn remove_peer(&mut self, focus: Row) -> Option<Row> {
        let Row::Text(Field::Peer(index, _)) = focus else { return None };
        self.peers.remove(index);
        Some(match index.checked_sub(1).or((!self.peers.is_empty()).then_some(0)) {
            Some(index) => Row::Text(Field::Peer(index, PeerField::PublicKey)),
            None => Row::Autoconnect,
        })
    }

    /// Puts a new key in the field that has the focus, if it takes one.
    pub fn generate(&mut self, focus: Row) -> bool {
        let Row::Text(field) = focus else { return false };
        let Some(secret) = self.secret_mut(field) else { return false };
        secret.stored = Secret::Known(match field {
            Field::PrivateKey => SecretKey::generate_private(),
            _ => SecretKey::generate_preshared(),
        });
        secret.input.clear();
        true
    }

    pub fn read(&self, findings: &mut Vec<Finding>) -> WgProfile {
        let (dns, dns_search) =
            parse(findings, Field::Dns, &self.dns, parse_dns).unwrap_or_default();
        WgProfile {
            interface: self.interface.text().to_owned(),
            private_key: secret(findings, Field::PrivateKey, &self.private_key),
            addresses: nets(findings, Field::Addresses, &self.addresses),
            dns,
            dns_search,
            listen_port: parse(findings, Field::ListenPort, &self.listen_port, parse_port),
            mtu: parse(findings, Field::Mtu, &self.mtu, parse_mtu),
            firewall_mark: {
                let mark = &self.firewall_mark;
                parse(findings, Field::FirewallMark, mark, parse_firewall_mark).flatten()
            },
            routes: self.routes,
            peers: self.peers.iter().enumerate().map(|(n, p)| peer(findings, n, p)).collect(),
        }
    }
}

fn nets(findings: &mut Vec<Finding>, field: Field, input: &Input) -> Vec<IpNet> {
    let parse_all = |text: &str| items(text).map(parse_net).collect();
    parse(findings, field, input, parse_all).unwrap_or_default()
}

fn secret(findings: &mut Vec<Finding>, field: Field, secret: &SecretInput) -> Secret {
    if secret.input.is_empty() {
        return secret.stored.clone();
    }
    parse(findings, field, &secret.input, parse_secret_key).map_or(Secret::None, Secret::Known)
}

fn peer(findings: &mut Vec<Finding>, index: usize, peer: &PeerForm) -> WgPeer {
    let field = |field| Field::Peer(index, field);
    WgPeer {
        public_key: {
            let field = field(PeerField::PublicKey);
            parse(findings, field, &peer.public_key, parse_public_key)
        },
        allowed_ips: nets(findings, field(PeerField::AllowedIps), &peer.allowed_ips),
        endpoint: parse(findings, field(PeerField::Endpoint), &peer.endpoint, str::parse),
        preshared_key: secret(findings, field(PeerField::PresharedKey), &peer.preshared_key),
        keepalive: {
            let field = field(PeerField::Keepalive);
            parse(findings, field, &peer.keepalive, parse_keepalive).unwrap_or(0)
        },
        stored_as: peer.stored_as,
    }
}
