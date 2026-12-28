//! NetworkManager backend for FeroVPN.
//!
//! `Update2` replaces a whole profile and `GetSettings` leaves the secrets out,
//! so a careless edit deletes both settings and passwords. [`NetworkManager::apply`]
//! is the only way this crate changes a profile, and it follows section 7.2 of the
//! specification to make that impossible.

mod backend;
mod client;
mod dbus;
mod edit;
pub mod openconnect;
mod plugins;
mod settings;
mod wireguard;

pub use client::{NetworkManager, OpenProfile};
pub use edit::Edit;
pub use settings::Settings;
