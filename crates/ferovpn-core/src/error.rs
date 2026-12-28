use thiserror::Error;

use crate::t;

/// Why a profile could not be opened or saved.
///
/// Every variant except [`SaveError::Backend`] means that nothing was written.
/// Fields hold setting names only, never values, so an error is safe to print.
#[derive(Debug, Error)]
pub enum SaveError {
    #[error("{}", t!("error-not-found"))]
    NotFound,

    #[error("{}", t!("error-unsupported-type", kind = .0))]
    UnsupportedType(String),

    #[error("{}", t!("error-not-authorised", detail = .0))]
    NotAuthorised(String),

    /// Someone else changed the profile after the user opened it.
    #[error("{}", t!("error-conflict", changed = list(.changed)))]
    Conflict { changed: Vec<String> },

    /// Saving now would delete a secret that could not be read.
    #[error("{}", t!("error-secrets-unreadable", detail = .0))]
    SecretsUnreadable(String),

    #[error("{}", t!("error-invalid-edit", detail = .0))]
    InvalidEdit(String),

    #[error("{}", t!("error-backend", detail = .0))]
    Backend(String),
}

/// Why an operation on a backend failed.
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Profile(#[from] SaveError),

    #[error("{}", t!("error-connect-failed", reason = .0))]
    ConnectFailed(String),

    /// The backend, or a plugin it needs, is not there.
    #[error("{0}")]
    Unavailable(String),
}

/// What reading a profile back after saving it showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    /// The backend stored exactly what was asked.
    Exact,
    /// These settings differ from what was asked. The write has already happened.
    Differs(Vec<String>),
    /// The profile was saved but could not be read back.
    Unavailable(String),
}

impl Verification {
    /// What to tell the user, if anything.
    pub fn warning(&self) -> Option<String> {
        match self {
            Verification::Exact => None,
            Verification::Differs(names) => Some(t!("saved-differs", names = names.join(", "))),
            Verification::Unavailable(reason) => Some(t!("saved-unverified", reason = reason)),
        }
    }
}

fn list(names: &[String]) -> String {
    if names.is_empty() { t!("a-hidden-setting") } else { names.join(", ") }
}
