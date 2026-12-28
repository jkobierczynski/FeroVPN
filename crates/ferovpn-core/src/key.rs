//! WireGuard keys.

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const LENGTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidKey;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; LENGTH]);

/// A private or preshared key. `Debug` does not show it.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; LENGTH]);

impl SecretKey {
    pub fn generate_private() -> Self {
        let mut key = Self::generate_preshared();
        // The same form that `wg genkey` prints.
        key.0[0] &= 248;
        key.0[31] = (key.0[31] & 127) | 64;
        key
    }

    pub fn generate_preshared() -> Self {
        let mut key = Self([0; LENGTH]);
        getrandom::fill(&mut key.0).expect("the kernel provides random numbers");
        key
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(x25519(self.0, X25519_BASEPOINT_BYTES))
    }

    pub fn expose(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(self.0))
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey")
    }
}

impl FromStr for SecretKey {
    type Err = InvalidKey;
    fn from_str(text: &str) -> Result<Self, InvalidKey> {
        decode(text).map(Self)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&STANDARD.encode(self.0))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for PublicKey {
    type Err = InvalidKey;
    fn from_str(text: &str) -> Result<Self, InvalidKey> {
        decode(text).map(Self)
    }
}

fn decode(text: &str) -> Result<[u8; LENGTH], InvalidKey> {
    let bytes = Zeroizing::new(STANDARD.decode(text).map_err(|_| InvalidKey)?);
    bytes.as_slice().try_into().map_err(|_| InvalidKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_matches_wg_pubkey() {
        // Checked with `wg pubkey`.
        let key: SecretKey = "+H8vNQZtXqbpjcfzKTes7LbAB0HRzbimp6+tR2sj9Hg=".parse().unwrap();
        assert_eq!(key.public().to_string(), "pBoq79NWSWlEaJZGzDxMh+ZCjeWtpUcA4udPIDmTQ3Y=");
        assert_eq!(*key.expose(), "+H8vNQZtXqbpjcfzKTes7LbAB0HRzbimp6+tR2sj9Hg=");
    }

    #[test]
    fn generated_keys_are_valid_and_differ() {
        let (a, b) = (SecretKey::generate_private(), SecretKey::generate_private());
        assert_ne!(a, b);
        assert_eq!(a.0[0] & 7, 0);
        assert_eq!(a.0[31] & 192, 64);
        assert_eq!(a.expose().parse(), Ok(a));
    }

    #[test]
    fn malformed_keys_are_refused() {
        let good = "+H8vNQZtXqbpjcfzKTes7LbAB0HRzbimp6+tR2sj9Hg=";
        // The last but one character of the fourth carries bits that no key has.
        for text in ["", "abc", &good[1..], &good.replace("Hg=", "Hh="), &format!("{good} ")] {
            assert_eq!(text.parse::<PublicKey>(), Err(InvalidKey), "{text}");
        }
    }

    #[test]
    fn debug_output_hides_the_key() {
        assert_eq!(format!("{:?}", SecretKey::generate_private()), "SecretKey");
    }
}
