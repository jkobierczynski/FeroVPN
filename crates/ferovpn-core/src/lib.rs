//! Backend-independent parts of FeroVPN. No terminal or D-Bus code belongs here.

pub mod backend;
pub mod certificate;
pub mod check;
pub mod conf;
mod error;
pub mod import;
pub mod key;
pub mod openvpn;
pub mod ovpn;
pub mod profile;
pub mod review;
pub mod secrets;
pub mod text;
pub mod wireguard;

pub use error::{Error, SaveError, Verification};
