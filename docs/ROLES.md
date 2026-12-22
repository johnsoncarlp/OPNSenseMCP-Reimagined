# Roles

A role limits which tools a client of this server may use. Set it with
`OPNSENSE_ROLE` where the server's other settings are. It is read once at
startup, and no tool can change it.

| Role | May |
|---|---|
| `viewer` | look at everything |
| `operator` | look at everything, and make temporary or easily reversed changes: toggle a rule, clear states, capture packets, renew a certificate |
| `firewall-admin` | look at and change rules, aliases, NAT, and the firewall log and states; nothing else |
| `dns-admin` | look at and change DNS; nothing else |
| `admin` | everything |

Combine roles with commas; the result is the sum. `OPNSENSE_ROLE=viewer,dns-admin`
reads everything and changes DNS.

## Start using roles

1. Pick a role: `viewer` if the agent only has to look.
2. Set `OPNSENSE_ROLE` and restart the server.
3. Call `test_connection`: it shows the active role and safety mode.

Without a role every tool is available, as before, and the server logs a
warning at startup. **From 2.0.0 on, a server without a role will only read.**
To keep full access, set `OPNSENSE_ROLE=admin`.

A role that does not exist, or a mistake in the role file, stops the server
from starting.

## Your own roles

Point `OPNSENSE_ROLES_FILE` to a JSON file, and name its roles in
`OPNSENSE_ROLE`:

```json
{ "dns-operator": { "allow": ["*:read", "dns:change", "firewall-aliases:operate"] } }
```

A permission is `<feature>:<level>`, with `*` for all. The features are those
in [PERMISSIONS.md](PERMISSIONS.md#privileges-per-feature).

| Level | Covers |
|---|---|
| `read` | looking only |
| `operate` | temporary or easily reversed actions |
| `change` | creating, editing and deleting configuration |
| `admin` | what gets around the other levels: raw SSH commands, firmware updates, `configure`, and reading, saving or restoring the whole configuration, which holds password hashes and keys |

The levels are separate: `dns:change` does not include `dns:read`.

## What a role covers

- Tools and `opnsense://` resources it does not permit are not listed, and are
  refused when called by name. `test_connection` is always available.
- `macro_play` needs the permission for every step, and
  sends nothing if one is missing. OPNsense uses the same request to toggle a
  rule and to edit it, so a macro that recorded a toggle needs
  `firewall-rules:change`.
- A deployment needs the permission on each kind of resource in it, such as
  `vlans:change`.
- `OPNSENSE_READ_ONLY=true` still blocks every change, whatever the role, and
  `OPNSENSE_DRY_RUN=true` still simulates the ones the role permits.

## Enforce it on the firewall too

A role limits this server, not its API key: anyone who can read the key can
call the firewall directly. So give the server an OPNsense user that is limited
to the same area:

```bash
node scripts/create-api-user.mjs --name dns-team --role dns-admin
```

This prints the API key and the matching `OPNSENSE_ROLE`.
[PERMISSIONS.md](PERMISSIONS.md#create-the-user) says how to run it.

- An OPNsense privilege covers a page, both viewing and changing it. A user for
  `operator` can therefore change more on the firewall than the role can here.
- A user for `viewer` has "Deny config write" and no privilege that can save
  the configuration, show a secret or update the firewall on its release. It
  keeps privileges whose unchecked actions only operate things (stopping a
  service, applying saved settings again): OPNsense has no "view only"
  privilege, so its key could do those. This server never does them for a
  viewer, whose tools send only reads ([details](PERMISSIONS.md#read-only-users)).
  Give an agent that has to restart services or run tests from the firewall
  the `operator` role.
- "Diagnostics: Configuration History" lets the key download the whole
  configuration, so it is left out, except for `admin`. Without it the NAT
  tools cannot read everything before OPNsense 26.1, and `list_backups`,
  `diff_backups` and `restore_backup` cannot read the config history at all;
  they say what is missing. `--config-history` adds it.
- SSH has its own login: only the role limits it.

## Give access to someone else

| Setup | What protects the firewall |
|---|---|
| They run the server themselves | Only the API key: they can read it and change the role. Limit the OPNsense user |
| You run the server for them over HTTP | The role and the key. They see neither, only their access token |

Over HTTP, run one server per role, each with its own token, port and API key.
Give each person or group their own OPNsense user, so you can withdraw access
and the firewall's log shows who changed what.
