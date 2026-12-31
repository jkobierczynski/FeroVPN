//! Which of NetworkManager's VPN plugins are installed.

use std::collections::HashSet;
use std::path::Path;

use ferovpn_core::t;

const FOLDERS: [&str; 2] = ["/usr/lib/NetworkManager/VPN", "/etc/NetworkManager/VPN"];
const SERVICES: &str = "org.freedesktop.NetworkManager.";

/// The D-Bus services of the installed plugins.
pub(crate) fn installed() -> HashSet<String> {
    let mut services = HashSet::new();
    for folder in FOLDERS {
        for file in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            let text = std::fs::read_to_string(file.path()).unwrap_or_default();
            // Older names of the same plugin are aliases.
            let names = text.lines().filter_map(|line| {
                line.strip_prefix("service=").or_else(|| line.strip_prefix("aliases="))
            });
            services.extend(
                names
                    .flat_map(|names| names.split(';'))
                    .map(|name| name.trim().to_owned())
                    .filter(|name| !name.is_empty()),
            );
        }
    }
    services
}

/// The settings in `data` that the installed plugin does not know. It would refuse to connect
/// with one of them.
pub(crate) fn unknown_settings<'a>(
    service: &str,
    data: impl Iterator<Item = &'a String>,
) -> Vec<String> {
    let Some(program) = program(service).and_then(|path| std::fs::read(path).ok()) else {
        // If nothing is known about the plugin, the settings are stored as they are.
        return Vec::new();
    };
    data.filter(|key| !mentions(&program, key)).cloned().collect()
}

fn program(service: &str) -> Option<String> {
    let files = FOLDERS.iter().filter_map(|folder| std::fs::read_dir(folder).ok()).flatten();
    let texts = files.flatten().filter_map(|file| std::fs::read_to_string(file.path()).ok());
    texts.into_iter().find_map(|text| {
        let find = |key: &str| text.lines().find_map(|line| line.strip_prefix(key));
        (find("service=")?.trim() == service)
            .then(|| find("program=").map(|p| p.trim().to_owned()))?
    })
}

/// Whether a program contains a name. The compiler can store it as the end of a longer one.
fn mentions(program: &[u8], name: &str) -> bool {
    let name = [name.as_bytes(), b"\0"].concat();
    program.windows(name.len()).any(|window| window == name)
}

/// Says what is missing and which package has it.
pub(crate) fn missing(service: &str) -> String {
    let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    match service.strip_prefix(SERVICES).and_then(|plugin| package(&release, plugin)) {
        Some(package) => t!("plugin-missing-package", package = package),
        None => t!("plugin-missing", service = service),
    }
}

fn package(os_release: &str, plugin: &str) -> Option<String> {
    if !matches!(plugin, "openvpn" | "openconnect" | "strongswan") {
        return None;
    }
    let ids: Vec<_> = os_release
        .lines()
        .filter_map(|line| line.strip_prefix("ID=").or_else(|| line.strip_prefix("ID_LIKE=")))
        .flat_map(|value| value.trim_matches('"').split(' '))
        .collect();
    let is = |names: &[&str]| ids.iter().any(|id| names.contains(id));
    if is(&["debian", "ubuntu"]) {
        Some(format!("network-manager-{plugin}"))
    } else if is(&["arch"]) {
        Some(format!("networkmanager-{plugin}"))
    } else if is(&["fedora", "rhel", "suse", "opensuse"]) {
        Some(format!("NetworkManager-{plugin}"))
    } else {
        None
    }
}

/// Whether the folders can be seen at all, so that nothing is called missing by mistake.
pub(crate) fn can_tell() -> bool {
    FOLDERS.iter().any(|folder| Path::new(folder).is_dir())
        || Path::new("/usr/lib/NetworkManager").is_dir()
}

#[cfg(test)]
mod tests {
    use super::{mentions, package};

    #[test]
    fn names_in_a_program() {
        let program = b"\x7fELF\0static-key\0data-ciphers-fallback\0";
        assert!(mentions(program, "key") && mentions(program, "data-ciphers-fallback"));
        assert!(!mentions(program, "data-ciphers"));
    }

    #[test]
    fn packages_by_distribution() {
        for (release, expected) in [
            ("NAME=Debian\nID=debian\n", Some("network-manager-openvpn")),
            ("ID=linuxmint\nID_LIKE=\"ubuntu debian\"", Some("network-manager-openvpn")),
            ("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"", Some("NetworkManager-openvpn")),
            ("ID=arch", Some("networkmanager-openvpn")),
            ("ID=nixos", None),
        ] {
            assert_eq!(package(release, "openvpn").as_deref(), expected, "{release}");
        }
        assert_eq!(package("ID=debian", "something-else"), None);
    }
}
