//! Reading a VPN profile from a file. Nothing in the file is run, and nothing is saved.

use std::io::{self, Read};
use std::path::Path;

use zeroize::Zeroizing;

use crate::check::{Field, Finding, Level, Surroundings, check, free_interface};
use crate::profile::{Config, Draft, ProfileEntry};
use crate::{conf, ovpn, t};

/// Far more than a real file needs. A larger one is not read into memory.
const MAX_SIZE: u64 = 1024 * 1024;

/// What a file contained.
#[derive(Debug, Clone)]
pub struct Import {
    pub draft: Draft,
    /// What could not be read, by line.
    pub findings: Vec<Finding>,
    /// Settings that FeroVPN cannot carry over.
    pub dropped: Vec<Dropped>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    pub line: usize,
    pub setting: String,
}

impl Import {
    /// Picks another interface if a profile already uses this one. Many files are called
    /// `wg0.conf`.
    pub fn avoid_used_interface(&mut self, profiles: &[ProfileEntry]) {
        let Config::WireGuard(wireguard) = &mut self.draft.config else { return };
        let interface = &mut wireguard.interface;
        let free = free_interface(interface, profiles);
        if free != *interface {
            let message = t!("interface-renamed", old = interface, new = free);
            self.findings.push(Finding::warning(Field::Interface, message));
            *interface = free;
        }
    }

    /// What is wrong with the file and with the profile it would become.
    pub fn all_findings(&self, around: Surroundings<'_>) -> Vec<Finding> {
        let mut findings = self.findings.clone();
        // A field that could not be read is not also missing.
        let unread = |finding: &Finding| {
            finding.field.is_some()
                && self.findings.iter().any(|f| f.level == Level::Error && f.field == finding.field)
        };
        findings.extend(check(&self.draft, around).into_iter().filter(|f| !unread(f)));
        findings
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// A file for `wg-quick`.
    WireGuard,
    OpenVpn,
}

impl FileType {
    /// Both types of file can be called `.conf`, so the content decides.
    pub fn of(text: &str) -> Self {
        let mut lines = text.lines().map(|line| line.trim_start_matches('\u{feff}').trim());
        let first = lines.find(|line| !line.is_empty() && !line.starts_with(['#', ';']));
        match first {
            Some(line) if !line.starts_with('[') && !line.contains('=') => FileType::OpenVpn,
            _ => FileType::WireGuard,
        }
    }
}

/// Reads a file, and warns if other users can read a key in it.
pub fn read(path: &Path, kind: Option<FileType>) -> io::Result<Import> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::other(t!("not-a-file")));
    }
    let text = read_limited(std::fs::File::open(path)?)?;
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let folder = std::path::absolute(path)?.parent().map(Path::to_owned);
    let mut import = parse(&text, &stem, folder.as_deref(), kind);

    use std::os::unix::fs::PermissionsExt;
    if metadata.permissions().mode() & 0o044 != 0 {
        let field = match &import.draft.config {
            Config::WireGuard(_) => Some(Field::PrivateKey),
            Config::OpenVpn(profile) => ovpn::field_of_inline_key(profile),
        };
        if let Some(field) = field {
            import.findings.push(Finding::warning(field, t!("key-file-readable")));
        }
    }
    Ok(import)
}

/// Reads the text of a file. Paths in it start from `folder`.
pub fn parse(text: &str, name: &str, folder: Option<&Path>, kind: Option<FileType>) -> Import {
    match kind.unwrap_or_else(|| FileType::of(text)) {
        FileType::WireGuard => conf::parse(text, name),
        FileType::OpenVpn => ovpn::parse(text, name, folder),
    }
}

pub fn read_limited(source: impl Read) -> io::Result<Zeroizing<String>> {
    // With the full capacity from the start, no copies of the keys stay behind.
    let mut text = Zeroizing::new(String::with_capacity(64 * 1024));
    source.take(MAX_SIZE + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_SIZE {
        return Err(io::Error::other(t!("file-too-large")));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "[Interface]\nPrivateKey = +H8vNQZtXqbpjcfzKTes7LbAB0HRzbimp6+tR2sj9Hg=\n";

    #[test]
    fn the_content_tells_the_type() {
        for (text, expected) in [
            (KEY, FileType::WireGuard),
            ("\u{feff}# a = b\r\n\r\nclient\r\n", FileType::OpenVpn),
            ("; comment\nremote vpn.example.com 1194\n", FileType::OpenVpn),
            ("<ca>\n", FileType::OpenVpn),
            ("PrivateKey = x", FileType::WireGuard),
            ("", FileType::WireGuard),
        ] {
            assert_eq!(FileType::of(text), expected, "{text}");
        }
    }

    #[test]
    fn reading_checks_size_and_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("wg7.conf");
        let findings = |text: &str, mode| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
            read(&path, None).unwrap().findings.len()
        };
        assert_eq!((findings(KEY, 0o600), findings(KEY, 0o644)), (0, 1));
        assert_eq!(read(&path, None).unwrap().draft.name, "wg7");
        // Without a key in it, everybody may read the file.
        assert_eq!(findings("client\nredirect-gateway\n", 0o644), 0);
        let inline = "client\nredirect-gateway\n<key>\nx\n</key>\n";
        assert_eq!((findings(inline, 0o600), findings(inline, 0o644)), (0, 1));

        std::fs::write(&path, "#".repeat(MAX_SIZE as usize + 1)).unwrap();
        assert!(read(&path, None).is_err());
        assert!(read(folder.path(), None).is_err());
    }
}
