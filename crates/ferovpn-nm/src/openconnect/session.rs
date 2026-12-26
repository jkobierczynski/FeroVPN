use std::collections::BTreeMap;
use std::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

/// The result of a login: everything the tunnel needs, valid for a short time.
///
/// The cookie alone is enough to use the VPN as this user, so `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    cookie: Zeroizing<String>,
    gateway: String,
    fingerprint: String,
    resolve: Option<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BadSession {
    #[error("OpenConnect did not report {0}")]
    Missing(&'static str),
    #[error("OpenConnect reported {0} twice")]
    Repeated(&'static str),
    #[error("OpenConnect reported an unusable {0}")]
    Invalid(&'static str),
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("gateway", &self.gateway)
            .field("fingerprint", &self.fingerprint)
            .field("resolve", &self.resolve)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Reads what `openconnect --authenticate` prints: `NAME='value'` lines meant for
    /// a shell, although nothing in the values is escaped.
    pub fn parse(output: &str) -> Result<Self, BadSession> {
        let field = |name: &'static str| {
            let mut values = output
                .lines()
                .filter_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                .map(|value| {
                    value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')).unwrap_or(value)
                });
            let value = values.next().filter(|value| !value.is_empty() && *value != "(null)");
            if values.next().is_some() { Err(BadSession::Repeated(name)) } else { Ok(value) }
        };
        let required = |name| field(name)?.ok_or(BadSession::Missing(name));

        let session = Self {
            cookie: Zeroizing::new(required("COOKIE")?.to_owned()),
            gateway: required("CONNECT_URL")?.to_owned(),
            fingerprint: required("FINGERPRINT")?.to_owned(),
            resolve: field("RESOLVE")?.map(str::to_owned),
        };
        // NetworkManager's plugin puts these on the command line of a new OpenConnect,
        // where a value that starts with a dash would be an option.
        if !session.gateway.starts_with("https://") {
            return Err(BadSession::Invalid("CONNECT_URL"));
        }
        if !["pin-sha256:", "sha256:", "sha1:"].iter().any(|p| session.fingerprint.starts_with(p)) {
            return Err(BadSession::Invalid("FINGERPRINT"));
        }
        if session.resolve.as_ref().is_some_and(|resolve| resolve.starts_with('-')) {
            return Err(BadSession::Invalid("RESOLVE"));
        }
        Ok(session)
    }

    /// Where the tunnel will go. Not always the address the user typed, because
    /// gateways can redirect.
    pub fn gateway(&self) -> &str {
        &self.gateway
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Under the names that NetworkManager's OpenConnect plugin uses.
    pub(crate) fn secrets(&self) -> BTreeMap<String, String> {
        let mut secrets = BTreeMap::from([
            ("cookie".to_owned(), self.cookie.to_string()),
            ("gateway".to_owned(), self.gateway.clone()),
            ("gwcert".to_owned(), self.fingerprint.clone()),
        ]);
        if let Some(resolve) = &self.resolve {
            secrets.insert("resolve".to_owned(), resolve.clone());
        }
        secrets
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const OUTPUT: &str = "COOKIE='openconnect_strapkey=MHc+/w==; webvpn=AD'lb='\n\
        HOST='192.0.2.1'\n\
        CONNECT_URL='https://vpn.test/'\n\
        FINGERPRINT='pin-sha256:cXde='\n\
        RESOLVE='vpn.test:192.0.2.1'\n";

    #[test]
    fn reads_every_field() {
        let secrets = Session::parse(OUTPUT).unwrap().secrets();
        // The quote inside the cookie is part of it.
        assert_eq!(secrets["cookie"], "openconnect_strapkey=MHc+/w==; webvpn=AD'lb=");
        assert_eq!(secrets["gateway"], "https://vpn.test/");
        assert_eq!(secrets["gwcert"], "pin-sha256:cXde=");
        assert_eq!(secrets["resolve"], "vpn.test:192.0.2.1");
    }

    #[test]
    fn resolve_may_be_empty_and_unterminated() {
        let output = OUTPUT.replace("RESOLVE='vpn.test:192.0.2.1'\n", "RESOLVE=");
        assert!(!Session::parse(&output).unwrap().secrets().contains_key("resolve"));
    }

    #[test]
    fn refuses_what_it_cannot_trust() {
        let parse = |from, to| Session::parse(&OUTPUT.replace(from, to)).unwrap_err();
        // Without a fingerprint the tunnel could end at a different server.
        assert_eq!(parse("pin-sha256:cXde=", ""), BadSession::Missing("FINGERPRINT"));
        assert_eq!(parse("pin-sha256:cXde=", "--script=x"), BadSession::Invalid("FINGERPRINT"));
        assert_eq!(parse("https://vpn.test/", "--script=x"), BadSession::Invalid("CONNECT_URL"));
        assert_eq!(parse("vpn.test:192.0.2.1", "--script=x"), BadSession::Invalid("RESOLVE"));
        assert_eq!(parse("HOST=", "COOKIE="), BadSession::Repeated("COOKIE"));
    }

    #[test]
    fn debug_hides_the_cookie() {
        let debug = format!("{:?}", Session::parse(OUTPUT).unwrap());
        assert!(debug.contains("vpn.test") && !debug.contains("webvpn"), "{debug}");
    }

    proptest! {
        #[test]
        fn never_panics(output in "(COOKIE|FINGERPRINT|CONNECT_URL|RESOLVE|=|'|\n|\\PC)*") {
            let _ = Session::parse(&output);
        }
    }
}
