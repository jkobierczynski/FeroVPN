# Test profiles

| File | Made with |
|---|---|
| `gnome-*.nmconnection` | nm-connection-editor 1.34.0, the GNOME editor |
| `kde-*.nmconnection` | plasma-nm 5.27.11, the KDE editor |
| `handmade-openconnect.nmconnection` | Written by hand to hold what the editors do not write |

The GNOME and KDE files were made by filling in the real editors and are stored
unchanged. In both OpenVPN profiles the user password belongs to the keyring, so it
is not in the file; the tests supply it through a secret agent.

The keys and passwords were generated for these tests and are used nowhere else.
