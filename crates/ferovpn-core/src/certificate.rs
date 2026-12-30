//! Looking into certificates and keys, to find mistakes before a connection fails.

use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use x509_cert::Certificate;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use zeroize::Zeroizing;

use crate::openvpn::KeyFile;
use crate::t;

/// Certificates and keys are small. A larger file is something else.
const MAX_SIZE: u64 = 1024 * 1024;

const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

/// Signatures that can be forged.
const WEAK_SIGNATURES: [(&str, &str); 6] = [
    ("1.2.840.113549.1.1.2", "MD2"),
    ("1.2.840.113549.1.1.3", "MD4"),
    ("1.2.840.113549.1.1.4", "MD5"),
    ("1.2.840.113549.1.1.5", "SHA-1"),
    ("1.2.840.10045.4.1", "SHA-1"),
    ("1.2.840.10040.4.3", "SHA-1"),
];

/// Reads the file or what was in the imported file.
pub fn content(file: &KeyFile) -> io::Result<Zeroizing<Vec<u8>>> {
    match file {
        KeyFile::Path(path) => read(path),
        KeyFile::Inline { content, .. } => Ok(content.clone()),
    }
}

fn read(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    // Before opening it, because opening a pipe would wait for its other end.
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::other(t!("not-a-file")));
    }
    if metadata.len() > MAX_SIZE {
        return Err(io::Error::other(t!("file-too-large")));
    }
    let mut content = Zeroizing::new(Vec::with_capacity(metadata.len() as usize + 1));
    std::fs::File::open(path)?.take(MAX_SIZE).read_to_end(&mut content)?;
    Ok(content)
}

/// Whether other users of this computer can read a file.
pub fn is_readable_by_others(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|metadata| metadata.permissions().mode() & 0o044 != 0)
}

struct Block<'a> {
    label: &'a str,
    /// Protected by a password in the way of older OpenSSL versions.
    encrypted: bool,
    content: Zeroizing<Vec<u8>>,
}

/// The parts of a PEM file. Text around them is allowed.
fn blocks(text: &str) -> Vec<Block<'_>> {
    let mut blocks = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let label = line.trim().strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----"));
        let Some(label) = label else { continue };
        let mut encrypted = false;
        let mut base64 = Zeroizing::new(String::with_capacity(text.len()));
        for line in lines.by_ref().map(str::trim) {
            if line.starts_with("-----END ") {
                break;
            } else if line.contains(':') {
                encrypted |= line.starts_with("Proc-Type:") && line.contains("ENCRYPTED");
            } else {
                base64.push_str(line);
            }
        }
        // What is encrypted this way still is valid Base64.
        if let Ok(content) = STANDARD.decode(base64.as_bytes()) {
            blocks.push(Block { label, encrypted, content: content.into() });
        }
    }
    blocks
}

/// What there is to say about a certificate.
#[derive(Debug, Clone, PartialEq)]
pub struct CertificateInfo {
    pub expires: SystemTime,
    pub weak_signature: Option<&'static str>,
    public_key: Vec<u8>,
}

/// The first certificate in a file, which is the one that counts. `None` if there is
/// none that can be read, for example in a PKCS#12 file.
pub fn certificate(content: &[u8]) -> Option<CertificateInfo> {
    let text = str::from_utf8(content).ok();
    let block = text.and_then(|text| {
        blocks(text).into_iter().find(|block| block.label.ends_with("CERTIFICATE"))
    });
    let certificate = Certificate::from_der(block.as_ref().map_or(content, |b| &b.content)).ok()?;
    let signature = certificate.signature_algorithm().oid.to_string();
    let to_be_signed = certificate.tbs_certificate();
    let expires = to_be_signed.validity().not_after.to_unix_duration();
    // In a certificate that has signed itself, nobody relies on the signature.
    let own_signature = to_be_signed.subject() == to_be_signed.issuer();
    let weak = WEAK_SIGNATURES.iter().find(|(oid, _)| *oid == signature).map(|(_, name)| *name);
    let public_key = &to_be_signed.subject_public_key_info().subject_public_key;
    Some(CertificateInfo {
        expires: SystemTime::UNIX_EPOCH + expires,
        weak_signature: weak.filter(|_| !own_signature),
        public_key: public_key.raw_bytes().to_owned(),
    })
}

/// Whether the text looks like a certificate or a key at all.
pub fn is_pem(content: &[u8]) -> bool {
    content.windows(11).any(|window| window == b"-----BEGIN ")
}

/// PKCS#12 files hold certificates and a key in one, and are not text.
pub fn is_binary(content: &[u8]) -> bool {
    content.first() == Some(&0x30)
}

/// Whether a password is needed to use the key.
pub fn is_encrypted(content: &[u8]) -> bool {
    let Ok(text) = str::from_utf8(content) else {
        // OpenVPN reads PKCS#12 files as if they always had a password.
        return is_binary(content);
    };
    blocks(text).iter().any(|block| block.encrypted || block.label == "ENCRYPTED PRIVATE KEY")
}

/// Whether the key belongs to the certificate. `None` if that cannot be told, as for an
/// encrypted key.
pub fn matches(certificate: &CertificateInfo, key: &[u8]) -> Option<bool> {
    let text = str::from_utf8(key).ok()?;
    let blocks = blocks(text);
    let block = blocks.iter().find(|block| block.label.ends_with("PRIVATE KEY"))?;
    if block.encrypted {
        return None;
    }
    let public_key = match block.label {
        "RSA PRIVATE KEY" => rsa_public_key(&block.content),
        "EC PRIVATE KEY" => ec_public_key(&block.content),
        "PRIVATE KEY" => {
            let key = pkcs8::PrivateKeyInfoRef::try_from(&block.content[..]).ok()?;
            match key.algorithm.oid {
                RSA => rsa_public_key(key.private_key.as_bytes()),
                EC => ec_public_key(key.private_key.as_bytes()),
                _ => None,
            }
        }
        _ => None,
    }?;
    Some(public_key == certificate.public_key)
}

fn rsa_public_key(der: &[u8]) -> Option<Vec<u8>> {
    pkcs1::RsaPrivateKeyRef::try_from(der).ok()?.public_key().to_der().ok()
}

fn ec_public_key(der: &[u8]) -> Option<Vec<u8>> {
    sec1::EcPrivateKey::try_from(der).ok()?.public_key.map(<[u8]>::to_owned)
}

/// How long the certificate is still valid. `None` if it has expired.
pub fn time_left(certificate: &CertificateInfo) -> Option<Duration> {
    certificate.expires.duration_since(SystemTime::now()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! data {
        ($name:literal) => {
            include_bytes!(concat!("../testdata/", $name)).as_slice()
        };
    }

    #[test]
    fn keys_and_their_certificates() {
        let ec = certificate(data!("ec.crt")).unwrap();
        let rsa = certificate(data!("rsa.crt")).unwrap();
        let sha1 = certificate(data!("sha1.crt")).unwrap();
        for (certificate, key, expected) in [
            (&ec, data!("ec.key"), Some(true)),
            (&ec, data!("ec8.key"), Some(true)),
            (&rsa, data!("rsa.key"), Some(true)),
            (&sha1, data!("sha1.key"), Some(true)),
            (&rsa, data!("sha1.key"), Some(false)),
            (&ec, data!("rsa.key"), Some(false)),
            (&ec, data!("ec-encrypted1.key"), None),
            (&ec, data!("ec-encrypted8.key"), None),
            (&ec, b"nonsense", None),
        ] {
            assert_eq!(matches(certificate, key), expected);
        }
    }

    #[test]
    fn encrypted_keys() {
        for (key, expected) in [
            (data!("ec-encrypted1.key"), true),
            (data!("ec-encrypted8.key"), true),
            (data!("ec.key"), false),
            (data!("rsa.key"), false),
            (b"", false),
        ] {
            assert_eq!(is_encrypted(key), expected);
        }
    }

    #[test]
    fn dates_and_signatures() {
        let info = |content| certificate(content).unwrap();
        assert_eq!(time_left(&info(data!("expired.crt"))), None);
        assert!(time_left(&info(data!("ec.crt"))).is_some());
        assert_eq!(info(data!("sha1.crt")).weak_signature, Some("SHA-1"));
        assert_eq!(info(data!("ec.crt")).weak_signature, None);
        assert_eq!(certificate(data!("ec.key")), None);
        assert_eq!(certificate(b"\x30\x03abc"), None);

        // Some tools write the certificate's details in front of it.
        let text = [b"Certificate:\n    Data: x\n", data!("ec.crt")].concat();
        assert_eq!(certificate(&text), certificate(data!("ec.crt")));
    }

    #[test]
    fn a_pipe_is_not_opened() {
        let folder = tempfile::tempdir().unwrap();
        assert!(read(folder.path()).is_err());
        assert!(read(Path::new("/dev/zero")).is_err());
    }
}
