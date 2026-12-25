//! Backend-independent parts of FeroVPN. No terminal or D-Bus code belongs here.

use thiserror::Error;

/// Why a profile could not be opened or saved.
///
/// Every variant except [`SaveError::Backend`] means that nothing was written.
/// Fields hold setting names only, never values, so an error is safe to print.
#[derive(Debug, Error)]
pub enum SaveError {
    #[error("the profile no longer exists")]
    NotFound,

    #[error("editing {0} profiles is not supported")]
    UnsupportedType(String),

    #[error("not allowed to read or change this profile: {0}")]
    NotAuthorised(String),

    /// Someone else changed the profile after the user opened it.
    #[error("the profile was changed by another program: {}", list(.changed))]
    Conflict { changed: Vec<String> },

    /// Saving now would delete a secret that could not be read.
    #[error("stored secrets could not be read, so nothing was saved: {0}")]
    SecretsUnreadable(String),

    #[error("invalid edit: {0}")]
    InvalidEdit(String),

    #[error("the backend reported an error: {0}")]
    Backend(String),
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

fn list(names: &[String]) -> String {
    if names.is_empty() { "a stored secret or hidden setting".to_owned() } else { names.join(", ") }
}
