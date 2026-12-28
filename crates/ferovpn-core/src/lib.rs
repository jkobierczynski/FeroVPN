//! Backend-independent parts of FeroVPN. No terminal or D-Bus code belongs here.

pub mod backend;
pub mod check;
pub mod conf;
mod error;
pub mod key;
pub mod profile;
pub mod review;
pub mod text;
pub mod wireguard;

pub use error::{Error, SaveError, Verification};
