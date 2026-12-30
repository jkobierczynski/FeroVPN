# FeroVPN

A VPN profile manager for the Linux terminal. It will create, edit, connect and
diagnose WireGuard, OpenVPN, IKEv2 and OpenConnect profiles through NetworkManager.

**Status:** early development. FeroVPN lists, connects and disconnects every VPN profile
that NetworkManager has, creates, edits and imports WireGuard and OpenVPN profiles, and
exports WireGuard profiles. It asks for the passwords and one-time codes of OpenVPN
connections. IKEv2 and OpenConnect profiles cannot be edited yet, and FeroVPN does not ask
for their passwords or for a WireGuard key that is not stored: such a profile connects if
its secrets are stored or the desktop asks for them.

It needs Linux with NetworkManager 1.36 or later, and for OpenVPN its plugin, which is in the
package `network-manager-openvpn` or `NetworkManager-openvpn`.

## Use

```sh
cargo install --locked --git https://github.com/jkobierczynski/FeroVPN ferovpn
ferovpn
```

Press `?` for the keys. The same operations exist as commands:

```sh
ferovpn list
ferovpn show PROFILE
ferovpn up PROFILE
ferovpn down PROFILE
ferovpn status
ferovpn import office.conf --name office
ferovpn import work.ovpn --user jdoe
ferovpn export PROFILE --with-secrets --output office.conf
ferovpn check office.conf
```

`list`, `show` and `status` can print JSON with `--json`. A command ends with 0 for
success, 1 for a general failure, 2 for wrong arguments, 3 if there is no such profile, 4 if
it is not allowed, 5 if the profile has errors, 6 if the connection failed and 7 if
NetworkManager or a plugin is missing.

- **Permission:** FeroVPN runs as a normal user. If the system wants a password first, for
  example over SSH, it asks for it in the terminal. This needs `pkttyagent`, a part of polkit.
- **Secrets** are never shown or accepted as arguments. An export has them only with
  `--with-secrets`, and only its owner can read the file.
- **Passwords** are asked at every connection, or stored by NetworkManager for all users if
  you type one in the editor. One-time codes are never stored. `ferovpn up` asks in the
  terminal; in a script it reads one line of standard input for each password or code.
  Passwords that another program keeps in the desktop's keyring stay there.
- **Certificates and keys** inside an `.ovpn` file go to `~/.cert/ferovpn`, readable only by
  you, and are removed with the profile. If the file only names them, they stay where they are.
- **Scripts** in imported files, such as `PostUp` or `up`, are never run. The import lists them and
  everything else that it cannot carry over.
- **Display:** `--ascii` avoids special characters and `NO_COLOR` turns off colours.

## Code

| Crate | Contents |
|---|---|
| `ferovpn-core` | Profiles, checks, `wg-quick` and `.ovpn` files, and the interface to backends. All text is in `messages/en.txt` |
| `ferovpn-nm` | NetworkManager backend with its secret agent, and logging in to OpenConnect gateways |
| `ferovpn` | The program |

## Trying an OpenConnect login

```sh
cargo run -p ferovpn-nm --example openconnect -- vpn.example.com
```

This logs in as FeroVPN would and stops there, without changing anything on the machine.
Add `--profile UUID` to bring up an existing NetworkManager profile with the result, and
`--protocol gp` or another of OpenConnect's names for gateways other than AnyConnect.

Single sign-on needs OpenConnect 9, a gateway that allows the "external browser" method,
and IPv6 on the loopback interface. If the browser is on another computer, for example
because you use SSH, it ends at a page on `localhost` that does not load. Copy the address
of that page and paste it into the prompt.

## Tests

```sh
cargo test
```

This runs against a mock NetworkManager and needs nothing else. To run the round-trip
test against the real daemon, on profiles made with the GNOME and KDE editors:

```sh
cargo test -p ferovpn-nm --test real_nm --no-run
sudo --preserve-env=PATH,HOME FEROVPN_NM_PROFILES=crates/ferovpn-nm/tests/profiles \
    scripts/with-private-nm.sh \
    cargo test -p ferovpn-nm --test real_nm -- --ignored --test-threads=1
```

The script starts a separate NetworkManager in its own namespaces. It does not touch
the profiles or network of the machine it runs on. It needs NetworkManager, its
OpenVPN and OpenConnect plugins, `dbus-daemon` and `nmcli`.

To set up a WireGuard tunnel from nothing with the terminal interface, and again with the
commands, in the same environment:

```sh
cargo build -p ferovpn
sudo scripts/with-private-nm.sh scripts/wireguard-tunnel.sh target/debug/ferovpn
```

This also needs `tmux`, `wg` and a kernel with WireGuard. The same for OpenVPN, with a
password and a one-time code from an `.ovpn` file, needs `openvpn`, `oathtool`, `openssl` and
`tmux`:

```sh
sudo scripts/with-private-nm.sh scripts/openvpn-login.sh target/debug/ferovpn
```

The OpenConnect logins run in the same environment, against `ocserv` and a simulated
single sign-on gateway:

```sh
cargo test -p ferovpn-nm --test openconnect --no-run   # prints the program's path
sudo scripts/with-private-nm.sh scripts/with-openconnect-gateway.sh PROGRAM all
```

This also needs OpenConnect 9, `ocserv`, `oathtool`, `openssl`, `curl`, `ping`, the OpenSSH
server and Python with `cryptography`.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).
