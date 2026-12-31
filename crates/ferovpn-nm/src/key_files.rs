//! Files for the certificates and keys that an imported file had in itself.

use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ferovpn_core::openvpn::{KeyFile, OvpnProfile};

/// Below the home folder. SELinux lets OpenVPN read keys only in `~/.cert`.
const FOLDER: &str = ".cert/ferovpn";

fn folder(uuid: &str) -> io::Result<PathBuf> {
    // It becomes part of a path that can be deleted.
    if uuid.len() != 36 || !uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let home = std::env::home_dir().filter(|home| home.is_absolute());
    Ok(home.ok_or(io::ErrorKind::NotFound)?.join(FOLDER).join(uuid))
}

/// Writes them to a folder that only the user can enter, and puts the paths in the profile.
/// Returns the folder, if one was needed.
pub(crate) fn write(profile: &mut OvpnProfile, uuid: &str) -> io::Result<Option<PathBuf>> {
    if !profile.files_mut().any(|file| matches!(file, KeyFile::Inline { .. })) {
        return Ok(None);
    }
    let folder = folder(uuid)?;
    let result = write_to(&folder, profile);
    if result.is_err() {
        remove_folder(&folder);
    }
    result.map(|()| Some(folder))
}

fn write_to(folder: &Path, profile: &mut OvpnProfile) -> io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
    for file in profile.files_mut() {
        let KeyFile::Inline { name, content } = file else { continue };
        let path = folder.join(*name);
        let options =
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path);
        match options {
            Ok(mut new) => new.write_all(content)?,
            // A PKCS#12 file has the certificate and the key, but it is one file.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if std::fs::read(&path)? != **content {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
        *file = KeyFile::Path(path);
    }
    Ok(())
}

pub(crate) fn remove_folder(folder: &Path) {
    // If this fails, the files stay where only the user can read them.
    let _ = std::fs::remove_dir_all(folder);
}

/// The folder that was made for a profile, if it is still there.
pub(crate) fn of_profile(uuid: &str) -> Option<PathBuf> {
    folder(uuid).ok().filter(|folder| folder.is_dir())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn only_the_user_can_read_the_keys() {
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join("a/b");
        let inline = |name, text: &str| {
            Some(KeyFile::Inline { name, content: text.as_bytes().to_vec().into() })
        };
        let mut profile = OvpnProfile {
            ca: Some(KeyFile::Path("/etc/ca.crt".into())),
            certificate: inline("client.p12", "both"),
            key: inline("client.p12", "both"),
            ..OvpnProfile::default()
        };
        write_to(&folder, &mut profile).unwrap();
        let path = folder.join("client.p12");
        assert_eq!(profile.key, Some(KeyFile::Path(path.clone())));
        assert_eq!(profile.certificate, profile.key);
        assert_eq!(profile.ca, Some(KeyFile::Path("/etc/ca.crt".into())));
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&path), mode(&folder)), (0o600, 0o700));
        assert_eq!(std::fs::read(&path).unwrap(), b"both");

        // A file that is already there is not overwritten.
        profile.key = inline("client.p12", "other");
        assert!(write_to(&folder, &mut profile).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"both");
    }

    #[test]
    fn a_folder_has_the_name_of_a_profile() {
        assert!(folder("8309b0aa-1c0d-4ba7-9e6e-a9b59ed19461").is_ok());
        for bad in ["", "..", "../../../../../../../../../../../../", "/etc"] {
            assert!(folder(bad).is_err(), "{bad}");
        }
    }
}
