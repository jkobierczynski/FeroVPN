//! NetworkManager backend for FeroVPN.
//!
//! `Update2` replaces a whole profile and `GetSettings` leaves the secrets out,
//! so a careless edit deletes both settings and passwords. [`NetworkManager::save`]
//! is the only way this crate writes a profile, and it follows section 7.2 of the
//! specification to make that impossible.

mod client;
mod edit;
pub mod openconnect;
mod settings;

pub use client::{NetworkManager, OpenProfile};
pub use edit::Edit;
pub use settings::Settings;
