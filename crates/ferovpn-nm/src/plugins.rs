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
    use super::package;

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
