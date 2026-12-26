# FeroVPN

A VPN profile manager for the Linux terminal. It will create, edit, connect and
diagnose WireGuard, OpenVPN, IKEv2 and OpenConnect profiles through NetworkManager.

**Status:** prototype. There is no program to run yet. What exists are the two parts that
carry the most risk: changing a profile without losing anything in it, and logging in to
OpenConnect gateways.

| Crate | Contents |
|---|---|
| `ferovpn-core` | Types shared by all backends |
| `ferovpn-nm` | NetworkManager backend: open a profile, save edits safely, log in to OpenConnect gateways and connect |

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
