# FeroVPN

A VPN profile manager for the Linux terminal. It will create, edit, connect and
diagnose WireGuard, OpenVPN, IKEv2 and OpenConnect profiles through NetworkManager.

**Status:** prototype. There is no program to run yet. What exists is the part that
everything else depends on: changing a profile without losing anything in it.

| Crate | Contents |
|---|---|
| `ferovpn-core` | Types shared by all backends |
| `ferovpn-nm` | NetworkManager backend: open a profile, save edits safely |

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
