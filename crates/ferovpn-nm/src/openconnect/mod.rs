//! Logging in to OpenConnect gateways, and starting the tunnel with the result.
//!
//! [`Login`] runs `openconnect --authenticate` as the current user and turns what it
//! asks into [`Step`]s. The [`Session`] it ends with goes to NetworkManager through
//! [`NetworkManager::connect`](crate::NetworkManager::connect), never to disk.

mod browser;
mod connect;
mod login;
mod session;

pub use browser::{CallbackError, finish_in_browser, run_as_browser};
pub use connect::ConnectError;
pub use login::{Gateway, Login, LoginError, Question, Step};
pub use session::{BadSession, Session};
