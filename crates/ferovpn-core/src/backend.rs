//! What the interfaces need from the software that runs the VPNs.

use std::collections::HashMap;

use async_trait::async_trait;
use futures_util::stream::BoxStream;

use crate::profile::{LocalNetwork, ProfileChange, ProfileEntry, ProfileId, Status};
use crate::secrets::SecretRequest;
use crate::{Error, Verification};

/// Something the user may need permission for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Read the secrets of a profile, or change, create or delete one.
    Modify,
    /// Connect or disconnect.
    Control,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    Granted,
    /// The user has to authenticate first.
    Ask,
    Denied,
}

#[derive(Debug)]
pub struct Saved {
    pub id: ProfileId,
    pub verification: Verification,
}

#[async_trait]
pub trait Backend: Send + Sync {
    /// All VPN profiles, without secrets, sorted by name.
    async fn list(&self) -> Result<Vec<ProfileEntry>, Error>;

    /// One profile as it is now, with its secrets.
    async fn read(&self, id: &ProfileId) -> Result<ProfileEntry, Error>;

    /// Stores a change without connecting or reconnecting.
    async fn save(&self, change: &ProfileChange) -> Result<Saved, Error>;

    async fn delete(&self, id: &ProfileId) -> Result<(), Error>;

    /// Connects, and returns when the connection is up or has failed.
    async fn up(&self, id: &ProfileId) -> Result<(), Error>;

    async fn down(&self, id: &ProfileId) -> Result<(), Error>;

    /// Every profile that is not down.
    async fn statuses(&self) -> Result<HashMap<ProfileId, Status>, Error>;

    async fn local_networks(&self) -> Result<Vec<LocalNetwork>, Error>;

    async fn permission(&self, action: Action) -> Result<Permission, Error>;

    /// What to ask the user while a connection starts, for one profile or for all. FeroVPN
    /// is asked for passwords as long as the stream exists.
    async fn secret_requests(
        &self,
        only: Option<&ProfileId>,
    ) -> Result<BoxStream<'static, SecretRequest>, Error>;

    /// Yields whenever a profile or connection may have changed.
    async fn changes(&self) -> Result<BoxStream<'static, ()>, Error>;
}
