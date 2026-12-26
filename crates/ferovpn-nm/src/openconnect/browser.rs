//! Single sign-on in the user's own browser.
//!
//! OpenConnect listens on `[::1]:29786`, starts the program given as
//! `--external-browser` with the login address, and waits. When the login is
//! complete the gateway sends the browser to `http://localhost:29786/api/sso/...`,
//! with a token that only this OpenConnect process can decrypt.
//!
//! FeroVPN names itself as that program, so that it gets the address and can decide
//! what to do with it. Over SSH the browser is on another machine and its last step
//! fails, but the address it could not open contains all that is needed.
//! [`finish_in_browser`] opens it here instead.

use std::io::{self, Write};
use std::net::Ipv6Addr;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(super) const SOCKET_VARIABLE: &str = "FEROVPN_BROWSER_SOCKET";

/// Fixed by the gateways, which send every browser there.
const PORT: u16 = 29786;
const PATH: &str = "/api/sso/";
/// OpenConnect reads the request line into a buffer of 4096 bytes.
const MAX_PATH: usize = 4000;
const TIMEOUT: Duration = Duration::from_secs(10);

/// Passes the login address on if OpenConnect started this program as the browser.
///
/// Call this first in `main`, and exit if it returns true.
pub fn run_as_browser() -> bool {
    let Some(socket) = std::env::var_os(SOCKET_VARIABLE) else {
        return false;
    };
    if let (Some(url), Ok(mut socket)) = (std::env::args().nth(1), UnixStream::connect(socket)) {
        let _ = socket.write_all(url.as_bytes());
    }
    true
}

#[derive(Debug, Error)]
pub enum CallbackError {
    #[error("this is not the address of a finished login; it starts with http://localhost:{PORT}")]
    NotACallback,
    #[error("OpenConnect did not accept this address")]
    Refused,
    #[error("OpenConnect is not waiting for a browser: {0}")]
    NotWaiting(#[from] io::Error),
}

/// Completes a login with the address a browser on another machine ended at.
pub async fn finish_in_browser(address: &str) -> Result<(), CallbackError> {
    let path = callback_path(address).ok_or(CallbackError::NotACallback)?;
    let mut stream = TcpStream::connect((Ipv6Addr::LOCALHOST, PORT)).await?;
    let mut answer = Vec::new();
    let exchange = async {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost:{PORT}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        stream.take(4096).read_to_end(&mut answer).await
    };
    // OpenConnect hangs up on what it does not like, which can look like any error.
    let _ = tokio::time::timeout(TIMEOUT, exchange).await;
    let accepted = [b"HTTP/1.1 200".as_slice(), b"HTTP/1.1 302"];
    if accepted.iter().any(|status| answer.starts_with(status)) {
        Ok(())
    } else {
        Err(CallbackError::Refused)
    }
}

/// The part to request, if this really is an address on OpenConnect's own port.
fn callback_path(address: &str) -> Option<&str> {
    let address = address.trim();
    // Browsers often leave the scheme out of what they show.
    let rest = address.strip_prefix("http://").unwrap_or(address);
    let host = ["localhost", "127.0.0.1", "[::1]"].iter().find_map(|h| rest.strip_prefix(h))?;
    let path = host.strip_prefix(':')?.strip_prefix(&PORT.to_string())?;
    let clean = path.bytes().all(|byte| byte.is_ascii_graphic());
    (path.starts_with(PATH) && path.len() > PATH.len() && path.len() <= MAX_PATH && clean)
        .then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_callback_addresses() {
        let path = Some("/api/sso/AAE%3D?return=https%3A%2F%2Fx");
        for address in [
            "http://localhost:29786/api/sso/AAE%3D?return=https%3A%2F%2Fx",
            "  localhost:29786/api/sso/AAE%3D?return=https%3A%2F%2Fx\n",
            "http://127.0.0.1:29786/api/sso/AAE%3D?return=https%3A%2F%2Fx",
        ] {
            assert_eq!(callback_path(address), path, "{address}");
        }
        for address in [
            "https://sso.test/saml/login",
            "http://localhost:29786/",
            "http://localhost:29786/api/sso/",
            "http://localhost:80/api/sso/AAE",
            "http://localhost:29786.example.com/api/sso/AAE",
            "http://localhost:29786/api/sso/A HTTP/1.1\r\nHost: x",
            "",
        ] {
            assert_eq!(callback_path(address), None, "{address}");
        }
    }
}
