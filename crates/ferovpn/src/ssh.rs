//! Whether the user would cut off their own SSH session.

use std::net::{IpAddr, UdpSocket};

use ferovpn_core::profile::Status;

/// This computer's addresses that the current SSH session uses. Empty without one.
pub fn own_addresses() -> Vec<IpAddr> {
    let connection = std::env::var("SSH_CONNECTION").unwrap_or_default();
    let mut parts = connection.split(' ').step_by(2);
    let (Some(client), Some(server)) = (
        parts.next().and_then(|client| client.parse::<IpAddr>().ok()),
        parts.next().and_then(|server| server.parse::<IpAddr>().ok()),
    ) else {
        return Vec::new();
    };
    // Answers can leave through another interface than the one they came in by.
    // Connecting a UDP socket looks up the route and sends nothing.
    let any: IpAddr = if client.is_ipv4() { [0; 4].into() } else { [0; 16].into() };
    let route = UdpSocket::bind((any, 0))
        .and_then(|socket| socket.connect((client, 9)).and_then(|()| socket.local_addr()));
    let mut addresses = vec![server.to_canonical()];
    addresses.extend(route.ok().map(|address| address.ip()));
    addresses
}

pub fn is_carried_by(own: &[IpAddr], status: &Status) -> bool {
    status.addresses.iter().any(|address| own.contains(address))
}
