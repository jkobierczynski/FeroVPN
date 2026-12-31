//! Passwords and codes that a connection needs while it starts.

use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// A question for the user. Dropping it means that the user does not want to answer.
#[derive(Debug)]
pub struct SecretRequest {
    /// The name of the profile that is being connected.
    pub profile: String,
    /// What the server says, as it is.
    pub message: Option<String>,
    /// What will happen to the answer, if that needs saying.
    pub note: Option<String>,
    pub fields: Vec<SecretField>,
    /// Takes one answer for each field. It closes when the answer is no longer needed,
    /// for example because another program gave it.
    pub answer: oneshot::Sender<Vec<Zeroizing<String>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretField {
    pub label: String,
    /// Whether to show what is typed.
    pub echo: bool,
}

impl SecretRequest {
    pub fn is_withdrawn(&self) -> bool {
        self.answer.is_closed()
    }

    /// Waits until nobody needs the answer any more.
    pub async fn withdrawn(&mut self) {
        self.answer.closed().await;
    }
}
