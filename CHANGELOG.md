# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `get_crowdsec_status`, `list_crowdsec_alerts` and `list_crowdsec_decisions` read CrowdSec (os-crowdsec plugin): whether it runs, its version, the registered machines and bouncers, the alerts and the active decisions (#302). They only read. The new `crowdsec` feature needs the privilege `page-user-crowdsec`; `create-api-user.mjs` adds it, but leaves it out of a read-only user, because it also allows deleting decisions.

### Internal

- CI fails when unit test coverage is below 85%, or 80% for branches (#279). docs/TESTING.md lists what is tested and the known gaps.

## [1.4.3] - 2026-12-29

Bug and security fixes only.

**Before you update:** existing setups keep working. The HAProxy tools now check the certificate of a server you add with `ssl` on, as OPNsense itself does by default. For a self-signed certificate, pass `sslVerify: false`, or the name of its CA in `sslCA`. Existing servers keep their setting. IaC plans with a property that does not exist are refused; until now it was ignored.

Two things to redo: block domains of two parts, such as `example.com`, once more (they were not blocked, see Security), and plan your IaC deployments again: rules deployed without `enabled` or `quick` are off or not quick, and the new plan corrects them.

### Security

- **HAProxy frontends and servers without the TLS protection expected** (GHSA-c6qv-3xq3-qh32). `haproxy_frontend_create` and `haproxy_frontend_update` with `ssl: true` reported success, but the frontend had no TLS: the switch and the certificates were sent under names OPNsense does not have. `haproxy_server_add` and `haproxy_backend_create` switched the certificate check of a new server off unless it was asked for, and `verify: "required"` was dropped; the check is now on unless `sslVerify: false` is given. `sslCA` takes the name or refid of a CA (a uuid, as described before, was always refused), also in `haproxy_server_update`, which says so when it turns TLS on for a server whose certificate is not checked. A frontend with `ssl` needs a certificate. An action whose `operator` contradicts the word in its `condition` is refused. **Check the frontends and servers you made with these tools.**
- **DNS blocking that blocked nothing** (GHSA-hjwm-43q9-84fx). `block_domain`, `block_multiple_domains` and `apply_blocklist_category` saved `example.com` as `@.example.com`, so a domain of two parts still resolved. Blocking it again repairs the old entry; `unblock_domain` removes both kinds. `add_`, `remove_` and `update_dnsbl_subscription` restarted Unbound without rebuilding the blocklists, so the change took effect only at the next blocklist update.
- **`clear_firewall_states`** (GHSA-7jjg-ph7g-vmpc) dropped nothing for networks, IPv6 addresses and most rule ids, and `192.0.2.1/32` dropped the connections of `192.0.2.132`. It now finds these states itself and drops exactly them, up to 2,000 per call; above that it drops nothing and says so. One plain IPv4 address still also matches the NAT address and the gateway of a connection; its description now says so.
- **Port forwards say whether they let traffic in** (GHSA-9qxq-932m-jvgv). `nat_create_port_forward` opens the port at once up to 25.7, but not from 26.1 on, and did not say so. The defaults stay; `allow_traffic` sets it, and the answer tells which it is. `nat_delete_outbound_rule` with both `uuid` and `description` deletes the rule with the uuid; it used the description.
- **Firewall rules missing from the lists** (GHSA-3733-h72g-c7j6). `list_firewall_rules` and `find_firewall_rules` left out the rules of the classic rules page without a word. They now add them as a note, and `list_firewall_rule_order` has them on 25.1 and 25.7 too.
- **IaC firewall rules created disabled** (GHSA-wp6m-wgj8-pq3g). The documented defaults were never applied: a rule without `enabled` was created disabled, and one without `quick` without it. Values of a wrong type and properties that do not exist, such as `destination_port` for `destinationPort`, are now refused when planning; a misspelled one was dropped, and the rule allowed more than meant.

### Fixed

- **`haproxy_server_update` changes only the fields it is given** (#247). It failed with a TypeError without `port`, and otherwise reset what was left out: a call without `ssl` or `sslVerify` turned TLS to the backend, or the check of its certificate, off. **If you used this tool, check those settings on the servers it changed.** An unknown UUID is refused (OPNsense would create a new server), a validation error is shown, and a change that is saved but not applied is reported as an error.
- **HAProxy server fields that were not saved** (#246): `sslSNI`, `maxConnections` and `backup` were sent under names OPNsense does not have, which it ignores while answering "saved". This also affected `haproxy_server_add` and `haproxy_backend_create`. `checkEnabled` has no counterpart in OPNsense, where health checks are switched on per backend; the server tools now say that it was not saved.
- **`haproxy_service_control`** (#248): `reload` called an endpoint that does not exist; it now applies the saved configuration with a graceful reload. `start`, `stop` and `restart` reported "failed" when they had worked, and `start` on a running HAProxy reports success.
- **HAProxy backends** (#253): `haproxy_backend_update` changes only what it is given; it reset the description, enabled a disabled backend and switched its health check off. **If you used it, check those settings.** `haproxy_server_add` and `haproxy_backend_create` now link the servers to the backend; before, they were created but never used. `haproxy_server_delete` takes the server out of its backends first.
- **HAProxy ACLs and actions** (#254) are saved the way the plugin stores them, in both of its layouts (os-haproxy 4 on 25.1 and 25.7, 5 from 26.1 on). Most ACLs were saved without their value or refused, and actions were never linked to their frontend, so they did nothing. ACLs and backends can be given by name; what OPNsense cannot store is refused with the alternative.
- **HAProxy tools report a failed apply** instead of success, and refuse to update an unknown UUID.
- `list_firewall_states` reads tables of more than 10,000 states in one request (#221), so states that come and go in between are no longer counted twice or missed.
- `monit_update_service`, `monit_update_test` and `monit_update_alert` work; they always failed (#255). `monit_status` lists the services, and a failed read is an error instead of "not running" (#256).
- `update_vlan` works; it always failed. The VLAN tools take the parent `interface` and refuse a tag that several interfaces have; `create_vlan` accepts a tag that another interface has (#257).
- `toggle_blocklist_entry` works, and only on blocked domains; `add_dnsbl_subscription` works without `target_uuid` and takes a `description` (#258).
- `create_firewall_preset allow-web` creates a rule each for ports 80 and 443, for the given `source`; it always failed (#259).
- IaC firewall rules work without `sequence` and with lower-case protocols, and `enabled: false` on a VLAN is refused, because OPNsense cannot disable one (#260).
- `nat_create_port_forward` with a port range uses its first port inside when there is no `local_port` (#261). `nat_create_outbound_rule` no longer says that an empty target means no NAT.
- The Monit, Kea, VLAN, Unbound, alias, NAT, gateway, ACME and HAProxy tools say so when a change is saved but OPNsense failed to apply it (#262).
- `find_arp_by_ip` matches subnets of any size (#263).
- `stop_packet_capture` and `delete_packet_capture` report an unknown job, and `net 192.0.2.0/24` works as a host filter (#264).
- `acme_add_action` refuses types whose settings it cannot give, and `acme_update_certificate` an update without fields (#265).
- `update_gateway_group` and `get_firewall_alias` say when a uuid does not exist (#266).
- `haproxy_backend_health` and `haproxy_stats` give the state HAProxy reports; servers without a health check were shown as in maintenance. An unknown backend is an error instead of an empty answer (#268). `checksPassed`, which was always 0, is gone.
- `list_snapshots` shows the notes, and `create_snapshot` says when OPNsense did not keep one: it stores them from 26.1 on (#269).
- `haproxy_backend_list`, `haproxy_frontend_list` and their `_get` tools show the stored values on OPNsense 25.1 too; they filled in defaults for what its lists leave out (#270).
- **`list_firewall_rule_order`** (#274): `interface` takes the identifier (`opt6`) as well as the name; the identifier left out the rules of the interface itself. It lists only the groups the interface is in, those for all WireGuard and OpenVPN interfaces included, and refuses an interface that does not exist. Packet counters work with a limited key on 26.7 too: they were missing, and `unusedOnly` then found nothing, as if every rule were in use. When they cannot be read, the answer says so.
- **Tools that filter by interface** (#275): `list_kea_leases`, `list_dhcp_leases`, `get_firewall_log`, `list_routes` and `list_discovered_hosts` take the identifier (`opt3`), the description or the device, and refuse an interface that does not exist. They returned an empty list for a name they did not know. When nothing in the firewall log matches, `get_firewall_log` says which time span it read. When the API key may not look the interface up, the answer says so. `list_dhcp_leases` fails when no DHCP server could be read, instead of listing no leases.
- **`nat_create_port_forward`, `nat_create_outbound_rule` over SSH** (#276; port forwards before 26.1): the interface can be given by identifier or description, and one that does not exist is refused. Any text was saved, and the rule then never matched. A port forward on an interface group is refused: a group has no address, so the rule was saved, but switched off.
- **Macros** (#277): a recorded alias or port forward can be played back. The recorder took the addresses of an alias for a secret and left them out, so playback refused that step.
- **`ssh_restore_config`** (#273) returns when everything is reloaded. With Kea DHCP on it reported a timeout after five minutes, although the configuration was restored, and **stopped Kea**, so the firewall served no DHCP until Kea was started again. The same happened with `rc.reload_all` in `ssh_execute` and `ssh_batch_execute`. The SSH tools also no longer wait for a service that a command left in the background, and say so when the connection was lost before a command ended.
- **`find_arp_by_hostname`** (#271) found nothing unless ISC DHCP was in use: OPNsense only looks names up when asked to, and the tool never asked. It now finds hosts by their name in DNS. For names from Kea or Dnsmasq leases, use `find_device_by_name`.

## [1.4.2] - 2026-12-22

Bug and security fixes only.

**Before you update:** your configuration keeps working; the settings file (`OPNSENSE_MCP_CONFIG`) is optional. A read-only user from `create-api-user.mjs` 1.4.1 lost too much: firewall rules and NAT on 26.7, logs, services, gateways and more. Run the script of this release with `--update` and the same options to get them back. `ping_host`, `traceroute_host`, `port_probe` and `check_firmware_updates` now need the `operator` role (or a role with `operate` in their area): they run jobs on the firewall. Read-only mode refuses them.

### Fixed

- **Review fixes before release** (#244): a settings file with broken JSON is reported by line and column only, never with text from the file; in dry-run mode `ping_host`, `traceroute_host`, `port_probe` and packet captures say that nothing was sent instead of "OPNsense refused"; macros recorded before 1.4.2 replay their searches as GET reads (they were refused for an operator and sent with the change key); MCP resources (`opnsense://…`) go through the same verb gate and secret scrubbing as read tools.
- **The TLS warning appears once** (#239). With a read key and a change key it was logged twice at startup.
- **Read tools send only reads** (#238). OPNsense's privileges don't tell reading from changing: a privilege covers a page for GET and POST alike, and "Deny config write" only stops saves. The server now does: a tool that only reads may send GET and six POSTs that only read and that OPNsense handles fully only as POST (firewall states, alias references, IPsec phase 2, the DNS blocklist test, the DNS queries of one client, log files). Each was checked in OPNsense's source for every supported release; anything else is refused before it is sent, whatever the mode or role. Searches go out as GET. Read-only mode and the `viewer` role no longer let through every POST named `search*` or `query*`, nor ping, traceroute, the port probe, packet captures or the update check.
- **A viewer is usable again** (#238). `--read-only` and `--role viewer` keep the privileges whose unchecked actions only operate things: services, sessions, states, interfaces, gateways, logs, health, and firewall rules and NAT from 26.1.11 on (including 26.7). **This reverses 1.4.1 on 26.7:** there OPNsense does not check "Deny config write" when rules or NAT are applied, so the read key itself can activate rule changes that someone else saved but did not apply. It cannot create or edit rules. The server never does this for a viewer; docs/PERMISSIONS.md lists this and every other such gap. **A viewer also keeps Kea, so it can read leases and reservations:** OPNsense has no narrower privilege, so from 26.1.5 the read key itself can read the Kea DDNS (TSIG) secret if one is set; the server scrubs it from answers. They still leave out what, on the firewall's release, saves configuration despite "Deny config write", shows a secret, or updates the firewall. The dry run says what each kept privilege still lets the key do, and docs/PERMISSIONS.md explains the gap in OPNsense's privilege model and lists them per release.

### Security

- **Secret field names in camelCase** (`clientSecret`, `sshPassword`, `authToken`) and `bindpw`/`seed` fields are scrubbed too (#244). A field named just `pass`, the firewall action, is not a secret.
- **hono 4.13.26** (GHSA-fchq-xxfc-3c5m, low). hono comes in through the MCP SDK; the advisory concerns its AWS Lambda adapters, which this server does not use. Pinned in `overrides` until the SDK requires it.
- **API keys outside the MCP client's config** (#239). `OPNSENSE_MCP_CONFIG` names a JSON file of `OPNSENSE_*` settings, so the keys need not sit in `.mcp.json` or `claude_desktop_config.json`, which are often shared or read by agents. Settings in the environment still work and win over the file. On Linux and macOS the server refuses a file that group or others may read or change (`chmod 600`). See CONFIGURATION.md, "Settings file".
- **No secrets in answers** (#238). Some read privileges return secrets on a plain GET (WireGuard private keys and PSKs, certificate keys, alias, Monit and HAProxy passwords, the Kea DDNS secret). The values of secret fields are now replaced in every tool answer and every recorded macro, whatever the role.

## [1.4.1] - 2026-12-22

Bug and security fixes only.

**Before you update:** nothing breaks. A security fix changes what `create-api-user.mjs` gives a read-only user (see Security); users it made before keep their privileges until you run it again with `--update` and the same options. After that, a read-only user is refused many tools, most on releases before 26.7.10, because it no longer gets privileges that also operate the firewall; use the `operator` role for those.

### Security
- A "read-only" API user from `create-api-user.mjs` (`--read-only` or `--role viewer`, the user documented for `OPNSENSE_READ_API_KEY`) was not read-only (GHSA-96g5-fph4-vmmr). "Deny config write" stops only saves that go through OPNsense's model code, so the key could still, depending on the release: save alias contents and the Unbound blocklist, roll back the stored firewall and NAT rules or apply pending ones, apply pending interface assignments, update and reboot the firewall, activate snapshots, stop services (Unbound, Dnsmasq, Kea, WireGuard, HAProxy and any other through Status: Services), reconfigure interfaces and gateways, end VPN sessions, drop firewall states, delete leases, clear logs and statistics, run captures, and read WireGuard, certificate and ACME keys, the Monit and HAProxy passwords, the passwords of URL table aliases and the Kea DDNS secret. Such a user now reads values and settings and operates nothing: every privilege it gets was checked against OPNsense's source, and the script reads the firewall's version for the ones OPNsense fixed in a later release (rules and NAT on 26.1.11 and later 26.1 releases, logs from 26.7.10). A read-only user therefore loses many tools, most on older releases; docs/PERMISSIONS.md lists them per release, and a refused tool names the privilege it lacks. Starting and stopping services is for the `operator` role. "Diagnostics: Configuration History" comes only with `--config-history`, also with `--features`. **Existing users keep their privileges**: run `create-api-user.mjs --update` with the same options, or set the group's privileges by hand from docs/PERMISSIONS.md.

### Fixed
- `move_firewall_rule` moves a rule before one that shares its sequence with a later rule: the rules tied with the target now go after it. The new order is checked before anything is saved, and if a move fails halfway, the old sequences are saved back, so no half-done order waits for the next apply, also when a request fails with an error. Rules sharing a number no longer pass each other while the new numbers are saved (#225).
- `list_backups` names the missing privilege, "Diagnostics: Configuration History", when the API user lacks it, instead of a bare 403. `create-api-user.mjs --role` gives it only to `admin` or with `--config-history`; docs/ROLES.md now says which tools need it (#226).
- `alias_table_add` and `alias_table_remove` send an address in the form pf lists it (lower case, IPv6 shortened, a network without host bits) and compare it as a number. `2001:DB8:0:0::1` was refused by OPNsense, and `192.0.2.5/24` was added but reported as missing. The answer shows `given` when the form changed (#227).
- `diff_backups` refuses to compare a revision with itself, which reported "no changes" (#228).
- `control_service` refuses to stop `syslog-ng`, which keeps the logs, and `openssh`, which carries the SSH fallback. Restarting them is still allowed (#229).
- `create-api-user.mjs` can bring a user it made up to date after an update of the server: `--update` sets the privileges of the user's group to what the same `--role` or `--features` need now, and shows what it added and removed; with `--dry-run` it only reads. The user and its API keys stay; `--new-key` adds one. Before, the script refused an existing user, and the only way was to change the group by hand (#231).
- `create-api-user.mjs` checks that the user it creates or updates is a member of no other group. OPNsense gives a new user the uid of a deleted one, and a group can still list that uid, so the new user could have gotten that group's privileges, such as those of `admins`. It then removes what it created, or changes nothing, and names the group.
- `test_connection` reports success for an API key without "System: Firmware", with the version read the way version gating does. It reported `success: false` and "Forbidden", although the key worked; a limited key leaves that privilege out on purpose, because it also allows updates and reboots (#232).
- With two keys, a read refused for the read key says so, also when the message names the missing privilege, and that it is not retried with the other key. It was a bare "Forbidden", for example `get_firmware_status` with a read user without "System: Firmware" (#234).
- docs/PERMISSIONS.md lists the exact privileges of each role for each OPNsense release, for creating the user by hand without the script; the README points to it.
- Each release now carries `create-api-user.mjs` as a file of its own, and the package includes it, so the script always matches the server's version. README: how to download and run it, including `--update` after an update; the feature list now includes 1.4.0's roles, rule placement, categories, alias tables, `control_service` and `diff_backups`.
- IaC firewall rules: `category` was sent as a field OPNsense does not have, so it was dropped. Category names or UUIDs are now looked up when deploying and sent as `categories`; an unknown name is refused before anything is sent. Without `category`, an update keeps the categories the rule has (#224).

## [1.4.0] - 2026-12-21

Safer firewall changes: roles that limit what a server may do, separate keys for reading and changing, and the tools that change things carefully.

**Before you update:** nothing breaks. Without a role everything works as before, with a warning at startup; from 2.0.0 on, a server without a role will only read. A limited API user needs more privileges for the new tools: [docs/PERMISSIONS.md](docs/PERMISSIONS.md) lists them per feature, and `scripts/create-api-user.mjs --role` creates a user that matches a role.

### Added
- Roles (#155): `OPNSENSE_ROLE` limits which tools clients may use, per area
  and level (`read`, `operate`, `change`, `admin`). Built in: `viewer`,
  `operator`, `firewall-admin`, `dns-admin`, `admin`; combine them with commas,
  or define your own in `OPNSENSE_ROLES_FILE`.
- `test_connection` also shows the active role and safety mode (#155).
- `scripts/create-api-user.mjs --role` creates an OPNsense user that matches a
  role, so the firewall enforces it too (#155).
- Separate keys (#185): with `OPNSENSE_READ_API_KEY` and
  `OPNSENSE_READ_API_SECRET`, tools that only look use a key of their own.
- README: how a call is checked, from the server's own gates to the API user's privileges on the firewall.
- Rule order: `create_firewall_rule` and `update_firewall_rule` take a
  `sequence` (#150), and `move_firewall_rule` puts a rule right before another
  one (#39). It checks the result before applying it, and works on every
  supported release.
- Floating rules (#151): `create_firewall_rule` and `update_firewall_rule` take
  `floating`, several interfaces, `quick`, and from OPNsense 26.1 on direction
  `any`. Both, and `create_firewall_preset`, say in which tier the rule is.
- Categories: `list_firewall_categories`, `create_firewall_category` and
  `delete_firewall_category`, and `categories` on a rule (#39). A category that
  a rule still uses is not deleted, also on 25.1, where OPNsense itself allows
  it. They need the privilege "Firewall: Categories".
- `export_firewall_rules` returns the rules as CSV (OPNsense 26.1 and later) (#39).
- Firewall aliases: `alias_table_add`, `alias_table_remove` and `alias_table_flush` block or allow an address right now through an external alias, without changing the configuration (#40).
- System: `control_service` starts, stops or restarts a service and waits until it is in the new state. The web interface and configd are refused, as is stopping a locked service (#194).
- Backups: `diff_backups` shows what changed between two configuration revisions; the last change by default. Secret values are blanked, also keys that span several lines, such as PEM private keys and OpenVPN static keys (#33).

### Changed
- `interface` of `create_firewall_rule` is a list. One name as text still works.
- The server's dependencies are pinned to exact versions, so an install from a release file gets the versions it was tested with. The packages those depend on still take the newest version their ranges allow: npm ignores a lock file in a release file (#82).
- The README's tested-releases table is replaced by a pointer to the release notes, whose **Tested on** section lists the exact OPNsense versions and patch levels each release was tested on.

### Fixed
- `create_firewall_alias` creates an external alias, which has no entries: `content` was required for every type.
- `create_firewall_rule` and `create_firewall_preset` find an interface by its description, and refuse an unknown name with the list of interfaces (#210).
- `list_firewall_rules` shows every interface of a rule instead of the first, and the names of its categories instead of one UUID (#210).
- On OPNsense 25.1, a limited API user from `create-api-user.mjs` now sees only the tools its release has. The server could not read the version with that user's privileges, so it offered tools from newer releases, which then failed with "Endpoint not found".

## [1.3.0] - 2026-12-21

Troubleshooting: read-only tools that show what is wrong right now.

**Before you update:** Node.js 20 is no longer supported, and a limited API user needs more privileges for the new tools. [docs/PERMISSIONS.md](docs/PERMISSIONS.md) lists them per feature; without them everything else keeps working.

### Added
- Log files: `read_log` reads the system, audit, gateway, Kea, Unbound and other logs, with filters on words, severity and age (#48).
- System: `get_system_status` (load, memory, disks, temperatures, alerts), `get_top_processes`, `get_system_health` (history of CPU, memory, states, traffic and more) (#34) and `list_services` (#41).
- Interfaces: `get_interface_statistics` for error and drop counters (#192) and `get_interface_traffic` for live bandwidth (#195).
- Network diagnostics: `port_probe` tests a TCP port from the firewall, `get_top_talkers` shows the busiest hosts (#71).
- DNS: `search_dns_queries`, `test_dns_blocklist` (OPNsense 25.7.8 and later) (#36), `get_dns_stats` and `reverse_lookup` (#193).
- Devices: `list_discovered_hosts` also finds hosts without a DHCP lease, and `find_device_by_mac` now falls back on it (OPNsense 25.7.11 and later) (#46).
- VPN: `list_openvpn_sessions` and `list_ipsec_sessions` (#49).
- [ROADMAP.md](ROADMAP.md): what the coming releases are for (#207).

### Changed
- `list_firewall_states` returns one line per state instead of about 38, 50 by default. New exact filters `src`, `dst`, `host`, `port`, `proto` and `direction`, and `count_by` for totals per gateway, rule or host. `verbose: true` returns OPNsense's full rows. The answer is now `{ scanned, matched, returned, truncated, states }`, at most 1000 states (#149).
- `get_firewall_rule` returns the values that are set instead of every value each field could have. `raw: true` returns the full model (#153).
- Node.js 20 is no longer supported: it reached end of life in April 2026. Use Node 22 or 24 (#206).
- jsonpath-plus updated to 11, which includes upstream security fixes (#127).

### Fixed
- `find_arp_by_interface` works with only the privileges listed for `devices`: an identifier such as `opt1`, or an interface without ARP entries, gave HTTP 403 (#217).
- `find_device_by_mac` finds a host on a network with more than 5000 discovered addresses, and says when host discovery could not be checked instead of "No device found" (#218).
- `search_dns_queries` describes `hours` as it works: the default of 24 applies with `client` only (#219).
- `test_dns_blocklist` refuses a list of domains, which OPNsense 26.7 would answer only for the first (#220).
- `get_interfaces` also lists the interfaces of a firewall without VLANs; it returned `{}` there (#211).
- `find_arp_by_interface` finds an interface by description or identifier (`LAN`, `opt1`), not only by device. An unknown name is an error instead of "none found" (#212).
- `add_dnsbl_subscription` can add the first blocklist, and `list_available_dnsbl` shows the lists before there is one. `list_dns_blocklist` shows the blocklist of OPNsense before 25.7.8, and domains blocked by name (#213).
- `list_firewall_rule_order` shows rules on an interface group that has a sequence as `group` instead of `other`, and rules whose interfaces no longer exist as `not applied` (#209).
- `interface_get_config` still names the device when OPNsense is slow to list its devices; it was empty (#214).

## [1.2.2] - 2026-12-21

Bug fixes only. Every tool now checks its arguments before it runs, so a call with a mistyped or wrong argument that used to be accepted can be refused.

### Fixed
- `nat_list_outbound`, `nat_analyze_config` and `nat_delete_outbound_rule` (by description) say when manual outbound rules may exist but could not be read, and which privilege is missing. Before, on 26.1.11 and later in automatic or disabled mode, an API key without "Diagnostics: Configuration History" got answers as if there were none (#187).
- `get_firmware_status` answers `updatesAvailable: null` (unknown) when no update check has run or the last one failed, instead of `false`, which read as "up to date". It also returns OPNsense's own `status` and `statusMessage`, and counts updates that only remove or downgrade packages (#188).
- Every tool's arguments are checked against its schema before it runs (#121). Before, a wrong type or a misspelled argument could be silently ignored.
  - A missing argument, a wrong type or a value that isn't in the list is refused. The message names the argument, and nothing is sent to the firewall.
  - Harmless mismatches are converted: `"5"` for `5`, `true` for `"1"`, `TCP` for `tcp`, one text for a list of texts. `null` for an optional argument counts as not given.
  - An unknown argument is refused by a tool that makes changes. A read-only tool runs without it and says so in its answer.
- Schemas list what the tools already accepted (#121): the server and ACL options of `haproxy_backend_create` and `haproxy_frontend_create` (an ACL's `value` is required), the `first` and `static-rr` balance methods, `snaplen` and `description` of `capture_packets`, the client certificate settings of `configure`, the `advanced` mode of `nat_set_mode`, and the `rdr`, `nat` and `binat` actions of `get_firewall_log`.

## [1.2.1] - 2026-12-13

Bug fixes, and documentation of the privileges the API user needs. No new tools and no configuration changes.

### Added
- [docs/PERMISSIONS.md](docs/PERMISSIONS.md): the OPNsense privileges each feature needs. `scripts/create-api-user.mjs` creates an API user with them (#171, #179).

### Fixed
- `iac_plan_deployment`, `iac_apply_deployment` and `iac_destroy_deployment` connect first, like other tools, instead of answering "IaC components not initialized" when the connection at start-up failed. `iac_list_resource_types` works without a connection (#166).
- Overlapping `configure` calls run one after the other, and the last one stays. Before, the server could be connected to one firewall while showing and refusing tools by the version and plugins of the other (#165).
- `macro_play` also counts a step as failed when OPNsense reports the failure in a normal answer: `not found` for an object or backup that no longer exists, or an apply or reconfigure whose status isn't `ok` (#164, #180).
- `list_firewall_rules` and `find_firewall_rules` no longer show a made-up rule (`pf-0`, pass any to any) on a firewall without automation rules. Rule statistics were read as if they were a rule (#172).
- Tools refused with "Forbidden" for a limited API key although its user had the right privilege now work: `list_arp_entries`, every `find_arp_by_*` and `get_arp_stats` (with "Diagnostics: ARP Table"; 25.7 and later), `list_routes` ("Diagnostics: Routing tables"; 25.1), and the interface names in `get_firewall_log` (25.7 and later). OPNsense checks privileges against the exact spelling of the URL, and the server used the other one. Keys with full access were not affected. `delete_route` now says that it needs "All pages" (#170).

## [1.2.0] - 2026-12-12

A refactor and bug-fix release: the same 165 tools, now built as feature modules, and no new ones. A minor release rather than a patch, because `ssh_execute` refuses commands it used to run: see "Upgrade notes".

### Upgrade notes
- **`ssh_execute` and `ssh_batch_execute` take one simple command at a time in every mode.** Pipes, redirection, `;`, `&&`, `$(...)` and wildcards are refused, even inside quotes (so most `awk` programs are too). Send several commands with `ssh_batch_execute`, and filter long output on the client side.
- **A failed macro step makes `macro_play` answer with an error**, where it used to say "completed" (#122).
- **Read-only mode no longer lists `ssh_reload_firewall` and `ssh_backup_config`.** Calls to them were blocked before, too (#148).

### Changed
- Each area's tools, with what every tool changes and which release, plugin or SSH access it needs, are declared in one module, `src/features/<area>.ts`. Tool names, schemas and answers are unchanged. Tests are grouped the same way, in `tests/features/<area>/` and `tests/core/` (#154).
- `ListTools` and `ListResources` return tools and `opnsense://` resources grouped by feature, so clients show them in a different order than before. `docs/TOOLS.md` and the README support matrix use the same groups (#154).

### Security
- `ssh_execute` and `ssh_batch_execute` check the whole command in every mode: one simple command, its name exactly on the allowlist. Before, outside read-only and dry-run mode only the start of the string was checked, so `ls; <anything>` ran `<anything>`. Pipes, redirection, chaining, substitution and wildcards are now refused, even inside quotes; run several commands with `ssh_batch_execute`. `service` takes a service name only, not a path such as `../../bin/sh`. The allowlist is not a sandbox: it still has commands like `cp` and `rm` (GHSA-h244-vr6x-qc7h).
- In read-only and dry-run mode, `cat`, `grep` and `xmllint` refuse a device file however its path is written (`//dev/zero`, `/tmp/../dev/zero`).

### Fixed
- A tool call that arrived while the server was still connecting to the firewall could fail with "Cannot read properties of null". It now waits when the connection comes from the environment settings, and during a `configure` call it says the server is not connected yet (#154).
- Read-only mode (`OPNSENSE_READ_ONLY=true`) hides `ssh_reload_firewall` and `ssh_backup_config`, and refuses them by name like any other write tool. They were listed although every call was blocked (#148).
- `macro_play` reports a failure when a call in the macro failed with an error: the result is marked as an error and lists each failed step with its error message. Before, it answered "completed" and left out the error. Playback still continues past a failed call (#122).
- `create_firewall_rule` and `update_firewall_rule` take `ipprotocol` (`inet`, `inet6` or `inet46`), and their results, like `create_firewall_preset`'s, say which address family the rule matches. Before, every rule was created for IPv4 only, without saying so. The default is still `inet` (#152).

## [1.1.0] - 2026-12-09

Fixes from a full code review of 1.0.0, plus dependency updates. A minor release rather than a patch, because a few behaviours change: see "Upgrade notes".

### Upgrade notes
- **SSH needs explicit settings.** The `ssh_*` tools and the SSH fallbacks are on only when `OPNSENSE_SSH_HOST` and `OPNSENSE_SSH_KEY_PATH` or `OPNSENSE_SSH_PASSWORD` are set. SSH no longer falls back to the `OPNSENSE_HOST` address or to `~/.ssh/id_rsa` (#16).
- **`macro_export` and `macro_import` are gone.** They failed on every call (#10).
- **Yes/no arguments are checked.** On the firewall-rule tools, `"false"` and `"0"` now mean no, and a value that is neither yes nor no is rejected instead of counted as yes (#12).
- **IaC plans apply once, against recorded state.** Plan again after an apply (#9, #95). Deployments applied with 1.0.0 recorded no state, so destroying them deletes nothing: remove what they created by hand.
- **A fatal error stops the server.** After an uncaught exception the server exits; reconnect it from the MCP client (#28).
- **SSH checks the host key.** Set `OPNSENSE_SSH_HOST_KEY`, or have the firewall in known_hosts; an unknown key is refused. If known_hosts lists the host, any other key is refused, even with `OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY=true`.
- **HTTP transports need a token off loopback.** Set `MCP_AUTH_TOKEN` to listen on a non-loopback address (including the Docker image), and `MCP_CORS_ORIGIN` for browser clients; CORS is off by default.
- **`download_packet_capture` takes `fileName`, not `path`.** Captures are saved in `CAPTURE_PATH`.
- **SSH read-only commands are stricter.** In read-only and dry-run mode, `ifconfig <interface>` needs `-n`, `ping` needs `-c` (1-10), `top` needs `-b`, and `xmllint` needs `--noout --nonet`.
- **Macros recorded with 1.0.0 may hold secrets** in files other local users can read: delete them from `~/.opnsense-mcp/macros` (or `MACRO_STORAGE_PATH`), or `chmod 600` the files and `chmod 700` the directory.

### Added
- `OPNSENSE_CA_PATH` names a PEM file with the CA (or the self-signed certificate) of the firewall's web GUI, so a firewall without a public certificate can be verified instead of turning verification off. The README, `.env.example` and `docker-compose.sse.yml` use it; `OPNSENSE_VERIFY_SSL=false` is no longer in any example (#15).
- The server logs a warning when certificate verification is off or `OPNSENSE_HOST` uses `http://`.

### Changed
- SSH is on only when `OPNSENSE_SSH_HOST` and `OPNSENSE_SSH_KEY_PATH` or `OPNSENSE_SSH_PASSWORD` are set; otherwise the `ssh_*` tools are hidden and refused with a message saying what to set. SSH no longer falls back to the `OPNSENSE_HOST` address or to `~/.ssh/id_rsa`. If you relied on that, set `OPNSENSE_SSH_HOST` and `OPNSENSE_SSH_KEY_PATH` (#16).
- `OPNSENSE_SSH_KEY_PATH` expands a leading `~/`. An unreadable key is an error instead of a silent switch to password authentication.
- Dry-run and read-only mode log the method, path and payload keys of a blocked or simulated write at WARN, not the payload. The payload, with secret-looking values redacted, is logged at DEBUG (#21).
- `LOG_FILE` is created with mode 0600. An existing file keeps its mode.
- Every tool declares what it changes (`firewall`, `ssh`, `local` or `none`) in `src/tools/writes.ts`. Read-only mode, dry-run and `docs/TOOLS.md` use the `firewall` set, which is unchanged; the contract test requires a declaration for every tool instead of guessing from tool names (#27).
- `bun install` and Dependabot take only package versions published at least 7 days ago (`bunfig.toml`, `.github/dependabot.yml`); `CONTRIBUTING.md` lists what to check in a dependency update (#131).
- The Docker image installs exactly the dependency versions in `bun.lock`, for the build and in the image, instead of resolving the ranges fresh on each build. Dev dependencies are not in the image (#25).
- `src/index.ts` is split into per-area tool modules (`src/tools/<area>.ts`, each tool a `{ definition, handler }` entry) assembled by `src/tools/index.ts`; tool names, order, descriptions, schemas and results are unchanged (#29).
- `CONTRIBUTING.md` now sets the workflow: an issue for every change, one problem per pull request, branch naming, Conventional Commits for commits and PR titles, squash merge, and private reporting for security issues (#2).
- Issue forms for bug reports and feature requests (blank issues are off) and a pull request template with the checklist.
- Unit tests for the IaC state store and macro storage.

### Removed
- Removed `macro_export` and `macro_import`. They called methods that did not exist and failed on every call with "storage.exportAll is not a function" (#10).
- Macro ids come from Node's `crypto.randomUUID()`; the `uuid` package is no longer a dependency (#31).

### Fixed
- `ssh_restore_config` gives the reload it starts (`rc.reload_all`) up to 5 minutes. With the default 30 s it reported a failed restore after the config was copied, and the timeout stopped the reload partway (#136).
- `configure` now builds every resource for the firewall it configures. Before, the Monit, ACME, interface and SSH tools failed after `configure` on a server started without credentials, and after reconfiguring, the Monit, ACME and interface tools still sent requests to the previously configured firewall (#4).
- Write tools report the simulated change in dry-run mode (`OPNSENSE_DRY_RUN=true`) instead of failing. Before, `delete_firewall_rule`, `create_vlan`, `block_domain`, the DNSBL subscription tools and the HAProxy, Monit and ACME write tools answered "Failed to ..." because the simulated response has no uuid or `saved` result (#5).
- `ssh_reload_firewall` and `ssh_backup_config` say "DRY RUN" in dry-run mode instead of reporting success. `ssh_backup_config` no longer claims a backup file exists when none was made (#6).
- `iac_apply_deployment` calls the right endpoints: VLAN changes went to `/api/api/...` and always failed with "Endpoint not found", and firewall rules were "not implemented". Each change is now applied (VLAN reconfigure, filter apply), and updates and deletes address the OPNsense uuid recorded at create time instead of the IaC id (#7).
- `iac_destroy_deployment` reports the real result: it said "destroyed successfully" even when a delete failed. On failure it now says so, lists the failed changes and keeps the deployment state. IaC runs no longer claim "Rollback was performed": there is no rollback, so a failed apply or destroy lists the changes that were made before the failure and stay on the firewall (#8).
- IaC deployments keep their state. An apply records the resources it changed with their OPNsense uuid, also after a partial failure (before, the state file always held `resources: {}`). Planning diffs against that state: an unchanged resource is left alone, a changed one is updated in place, one no longer listed is deleted, so applying again no longer creates duplicates. A plan can be applied once. A dry-run apply writes no state. `iac_destroy_deployment` deletes by the recorded uuid, treats "not found" as already gone, continues past a failed delete and keeps only the entries still to delete, so it can be retried. Each IaC result carries only the logs of its own run (#9, #95).
- `macro_play` with parameters works: string values were inserted with an extra pair of quotes, which made every call with a parameter fail with invalid JSON. Templates are now filled inside string values only; a value that fills a whole string keeps its type (#11).
- `create_firewall_rule`, `update_firewall_rule` and `toggle_firewall_rule_log` read yes/no arguments sent as strings correctly. Before, `"false"` or `"0"` counted as true, so `destinationNot: "false"` created a rule matching everything except the destination, and `enabled: "false"` created the rule enabled. A value that is neither yes nor no is now rejected (#12).
- `list_firewall_rules` and the tools built on it report API errors (missing privilege, timeout) instead of answering with an empty list or rules cached earlier, and `get_firewall_rule` no longer turns such errors into "not found" (#13).
- The SSH idle-disconnect check no longer keeps the process alive (for example after a startup error), and the server builds one SSH executor shared with the NAT tools instead of one per resource (#17).
- An SSH command or helper script that times out is now stopped on the firewall (KILL, then its channel is closed) instead of being left running while the next command starts, and the timeout message says it may still have completed (#18).
- HTTP transport (`/mcp`): request bodies over 1 MiB get 413, invalid JSON gets 400 instead of 500, and a request that is not `initialize` and has no session gets 400 (404 for an unknown session id) instead of creating a server instance that was never closed (#19).
- Logged errors keep their message (and HTTP status) instead of printing `{}`, with the stack at `LOG_LEVEL=debug`; logging a cyclic object no longer throws (#20).
- `download_packet_capture` reports an error when the capture is gone or OPNsense answers with anything but a zip, instead of saving the error response as the capture file. Binary downloads (also the config download used for NAT on older releases) now fail on an HTTP error status (#22).
- `configure` accepts a bare hostname or IP (optionally with a port), as its schema asks for, by assuming `https://` like `OPNSENSE_HOST` does. Before, it failed with "Invalid URL" (#23).
- `ssh_reload_firewall` runs `configctl filter reload` only and reports its output. It no longer also runs `pfctl -f /tmp/rules.debug`, which could load a stale ruleset (#26).
- An uncaught exception now ends the server (exit status 1, after logging it with its stack) instead of the server running on in an unknown state. Reconnect the server from the MCP client afterwards (in Claude Code: `/mcp`). Unhandled promise rejections are logged by their reason (#28).
- Concurrent first tool calls share one initialization instead of each connecting and building its own client, resources and SSH executor (#32).
- `list_firewall_rules` also reports the error when `filter/get` is denied and the legacy fallbacks are denied too or answer with no rules, instead of an empty list (#96).
- `macro_play` encodes parameter values it puts into an API path, so a value containing `/` or `?` stays one path segment, and refuses `.` and `..` there (#97).
- An HTTP redirect from the firewall now says where it points and to set that URL as the host, instead of a bare "API error: 301" (#99).
- The safety-modes doc names `src/tools/writes.ts` as the list of write tools (#100).

### Security
Fixes for the advisories published with this release.

- SSH read-only and dry-run modes: stricter command checks. A command now counts as read-only only if it is one simple command with no shell metacharacters, and every flag and operand is on a per-command allowlist. Commands that read, such as `ifconfig <interface>` (now with `-n`), `ping` (now with `-c` 1-10), `top` (now with `-b`) and `xmllint` (now with `--nonet`), must be written in a form that only reads and ends on its own. `ssh_system_status` no longer uses pipes, so it keeps working in read-only mode.
- `ssh_test_vlan_connectivity`, `ssh_backup_config` and `ssh_restore_config`: arguments are validated and quoted. The interface must be an interface name and the target an IPv4 address; backup names must be `.xml` file names, and restores only read `.xml` files directly in `/conf/backup`.
- SSH: the firewall's host key is verified before any credential is sent. It must match `OPNSENSE_SSH_HOST_KEY` (new) or the host's entry in known_hosts (`OPNSENSE_SSH_KNOWN_HOSTS`, default `~/.ssh/known_hosts`). An unknown key is refused unless `OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY=true`; the error shows the fingerprint to pin. Setups that connected to an unknown key before need one of these (see `CONFIGURATION.md`).
- HTTP transports (`sse`, `streamable-http`): no CORS header unless the origin is listed in `MCP_CORS_ORIGIN` (default is now none, was `*`); requests from unlisted browser origins and, without a token, with a non-loopback `Host` header are refused. New `MCP_AUTH_TOKEN` (bearer token) is required to listen on a non-loopback address, including the Docker image; new `MCP_ALLOWED_HOSTS`. See `CONFIGURATION.md`.
- API requests: paths with dot segments, encoded or back slashes and similar are refused before they are sent, and firewall-rule and HAProxy tools accept only UUIDs as ids.
- Macro recordings: fields whose names suggest a secret (password, key, token, certificate and private key, PSK, seed, content and similar) are stored as `[REDACTED]` in requests and responses, response bodies of reads and response headers are not stored, and macro files are written readable by the owner only. Replaying a call with a redacted field is refused unless the recording is edited to take the value as a `{{parameter}}`.
- IaC tools: deployment names are validated (1-64 letters, digits, `.`, `_`, `-`; no leading dot), and deployment state files are only read, written or deleted inside the state directory.
- Macro tools: macro ids are validated (UUIDs or plain slugs), and macro files are only read, written or deleted inside the macro directory.
- `download_packet_capture` saves only into the captures directory (`CAPTURE_PATH`, default `~/.opnsense-mcp/captures`), never replaces an existing file, and writes it readable by the owner only. Its `path` argument is replaced by `fileName`, a plain file name; a call that still passes `path` is refused with a message saying so.

### Security: dependencies
- Updated `follow-redirects`, `zod`, `@modelcontextprotocol/sdk` and the SDK's transitive dependencies to releases with published advisories fixed (in range; `bun audit --prod` is clean) (#14).
- The OPNsense API client no longer follows HTTP redirects, so the API key and secret are never resent to another URL.
- `package.json` requires the dependency versions with the security fixes (MCP SDK 1.32.0, axios 1.20.0, zod 4.6.6, follow-redirects 1.16.2), not only `bun.lock`, so an npx install cannot resolve older ones (#98).
- Dependency updates: `@modelcontextprotocol/sdk` 1.32.2, `axios` 1.22.0 (which itself requires `follow-redirects` 1.16.2, so npx installs get it too) and `zod` 4.6.7; for development `tsx` 4.23.15 and `@types/node` 25.9.12. CI uses `actions/setup-node` 7 and `actions/download-artifact` 8.

## [1.0.0] - 2026-12-09

First release of this fork. Everything under this heading is what changed from the upstream project.

### Added: install with npx from a GitHub release
- Each release carries the built package: `npx -y https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/releases/download/v1.0.0/opnsense-mcp-reimagined-1.0.0.tgz`. The release workflow builds, tests and packs it; nothing goes to npm.

### Removed: code the server never used (breaking for anyone importing internals)
- The unfinished "v2" architecture: plugin system, SSE event bus, `server-v2.ts`, the dashboard, the database/network-query layer and its migrations.
- The Redis/Postgres cache manager: it was built when `ENABLE_CACHE=true`, but no tool read from it. `ENABLE_CACHE`, `CACHE_TTL`, `REDIS_*` and `POSTGRES_*` are gone, with `ioredis`, `pg`, `drizzle-orm`, `express`, `cors` and `dotenv`.
- Unused API-client helpers (ISC DHCP static mappings, Unbound access lists and others), unused methods across the resources, and scripts for one particular network (DMZ/NFS fixes).
- Upstream docs that described tools or behaviour that no longer exist. `CONFIGURATION.md` is rewritten from the settings the code reads (the old one described `{{keychain:…}}` placeholders that were never implemented).
- `tsconfig.json` now has `noUnusedLocals`.

### Changed (breaking)
- Node.js 20 or newer (18 is end of life).
- The SSE / Streamable HTTP transports listen on 127.0.0.1 unless `--host`/`MCP_SSE_HOST` says otherwise (they have no authentication). The Docker image passes `--host 0.0.0.0`, and `docker-compose.sse.yml` publishes it on localhost only.
- Macros are kept in `~/.opnsense-mcp/macros` (was `./.opnsense-macros` in the working directory) and IaC deployment state in `~/.opnsense-mcp/state` (was `./state`, which was never created, so saving failed).

### Fixed
- From 26.1.11 the NAT API lists manual outbound rules only in hybrid and advanced mode. In automatic or disabled mode `nat_list_outbound` missed them and `nat_delete_outbound_rule` could not find one by description; they now come from the config backup API, marked `inactive: true`.
- `list_snapshots` failed on 26.7.11 without ZFS, which answers with null rows.
- The server reported version 0.9.0; it now reports package.json's.
- The Dockerfile could not build (no lockfile, and it skipped the compiler); it now builds the release package.

### Added: supported releases and the support matrix
- Supported: the four most recent community releases, rolling (today 25.1, 25.7, 26.1, 26.7), and the Business Edition releases built on them (25.4, 25.10, 26.4, 26.10). `SUPPORTED_RELEASES` and friends in `src/utils/opnsense-version.ts`.
- The README matrix of every tool on every supported release (API, config backup API, SSH, plugin, from a patch release, unavailable) is generated by `npm run docs:tools` and checked by `--check`; `docs/TOOLS.md` shows the SSH/config fallbacks too.

### Changed: NAT parity on releases before 26.1
- Port forwards, GUI outbound rules (before 26.1) and the NAT mode (before 26.1.11) are read from config.xml through the config backup API, so listing works without SSH.
- Changes on those releases go over SSH to a PHP helper that uses OPNsense's own `write_config()` and `filter_configure()`, as the GUI does. Port forwards pass their own traffic (`associated-rule-id` pass), need a unique description and are addressed by description or `#<n>`.
- `nat_list_outbound` before 26.1 now includes rules made under Firewall > NAT > Outbound (`legacy: true`), which the API does not return.

### Fixed
- Before 26.1, NAT changes over SSH rebuilt config.xml through xml2js with attributes ignored, which drops every MVC item's `uuid` attribute; they also wrote the mode "manual" (OPNsense: "advanced") and returned a random uuid nothing could find again. Replaced by the helper above.
- Update/toggle of outbound NAT rules no longer reports success without doing anything; they now say they are not supported.

### Changed: one test framework (Jest)
- Tests run on Jest only (ESM via ts-jest; `npm test` sets `NODE_OPTIONS=--experimental-vm-modules`). Vitest is removed.
- `acme-client`, `dnsbl-subscription` and `monit` tests (72 tests) were Jest files that the Vitest config never picked up, and they imported the compiled `dist/`. They now run against `src/`.
- Removed `test-suite/` (live scripts hard-coded to one network's DMZ and NFS server, which created real firewall rules) and eleven `test:*` npm scripts, seven of which pointed at files that no longer existed.

### Added: status, diagnostics and prompts
- `list_kea_leases` (24.1+): Kea DHCPv4 leases with hostname, interface, expiry and reservation flag.
- `get_gateway_status` (20.7.4+), `get_firmware_status` (19.7+).
- `ping_host` (23.1.6+) and `traceroute_host` (23.1.7+) over the API; usable in read-only mode.
- `clear_firewall_states` (21.7+): drop states for an address/network or one rule; refuses to drop everything.
- `list_firewall_rule_order` (24.1+ or os-firewall): rules in evaluation order with tier and pf hit counters; `unusedOnly` finds enabled rules nothing matched.
- `get_wireguard_status` (24.1+ or os-wireguard): instances, peers, handshakes; private keys stripped.
- NAT over the API: `nat_list_outbound`, `nat_list_port_forwards`, mode and rule create/delete use `firewall/source_nat` (24.1+), `firewall/d_nat` (26.1+) and `general.snat_mode` (26.7+), falling back to SSH; new `nat_list_one_to_one` (24.1.9+) and `nat_list_npt` (24.1+).
- Packet capture over the API (22.7.7+): `capture_packets` (one shot: capture N seconds, return decoded packets, clean up), and `start_packet_capture`, `list_packet_captures`, `get_packet_capture`, `stop_packet_capture`, `download_packet_capture` (.pcap zip for Wireshark) and `delete_packet_capture` for longer captures. Interfaces by name, identifier or device. Allowed in read-only mode, like ping: nothing in the configuration changes.
- Gateways and routing: `list_gateways`, `update_gateway` (24.1+); `list_gateway_groups`, `create_gateway_group`, `update_gateway_group`, `delete_gateway_group` (26.7+); `list_routes` (19.7+), `delete_route` (20.1+); `reload_interface` (24.1+).
- Firmware: `check_firmware_updates`, `update_firmware` (minor updates only; 21.1.3+), `get_firmware_update_progress`; ZFS snapshots `list_snapshots`, `create_snapshot`, `delete_snapshot` (24.7.3+; refuses the active boot environment).
- DNS blocklist allowlist: `list_dnsbl_policies`, `update_dnsbl_allowlist` (25.7.8+); domains become domain-and-subdomain patterns and the blocklists reload.
- Live alias contents: `get_alias_contents` and `find_aliases_for_ip` (19.7+).
- `tests/unit/tool-contract.test.ts`: starts the server and checks every advertised tool (handler present, schema valid, required arguments declared, gates name real tools, write tools flagged and hidden in read-only mode).
- MCP prompts: `troubleshoot_blocked_traffic`, `safe_firewall_change`, `egress_review`, `add_allow_rule`.
- `docs/TOOLS.md`, generated by `npm run docs:tools`, with each tool's required release or plugin.

### Fixed
- `list_firewall_rule_order` left out every single-interface rule on 25.1.5 – 26.1.0, where `search_rule` without an interface returns only floating and multi-interface rules. It now fetches the missing interfaces individually.
- On 24.x a missing endpoint answers HTTP 400 "controller … not found", not 404, so plugin probes saw HAProxy and ACME as installed and NAT tools called the port-forward API that 24.x lacks. Both forms now count as missing (`isMissingEndpoint`).
- `nat_create_outbound_rule` failed on 25.x and older ("rule.target: A value is required"): it sent an empty target. It is now left out unless given.
- `update_gateway` refused dynamic gateways that were never edited ("no stored configuration"). It now stores them as the GUI does.
- The NAT errors name the right releases: port forwards reached the API in 26.1, the outbound NAT mode in 26.1.11.
- `update_firewall_rule`, `toggle_firewall_rule` and `toggle_firewall_rule_log` failed on 26.x with "Unexpected error": they re-posted the whole rule, and getRule now returns an `audit` field that setRule rejects. Updates now send only the changed fields (setRule keeps the rest).
- `nat_create_port_forward` and `nat_create_outbound_rule` ignored `enabled: false`, and `nonat: true` was dropped, when given as JSON booleans rather than "0"/"1": a rule meant to be disabled was created live. Yes/no arguments now accept booleans and "1"/"0"/"true"/"false".
- `ssh_restore_config` was not flagged as a write, so read-only mode still listed it (the SSH layer would have refused the command).
- `nat_get_mode` reported "automatic" whenever it could not read the configuration; it now reads the real mode or reports an error.
- `list_dhcp_leases`, `find_device_by_name`, `find_device_by_mac` and `get_devices_by_interface` only read ISC DHCP, which left core after 25.7, so they returned nothing on current releases. They now merge leases from ISC, Kea and dnsmasq, skipping whichever is not installed.
- `find_devices_on_vlan` assumed the original author's interface names; it now asks the firewall which interface carries the VLAN tag.

### Removed (breaking): network-specific "fix" tools
The tools below encoded one particular network: a DMZ on `opt8` (10.0.6.0/24)
reaching an NFS server at 10.0.0.14 on 10.0.0.0/24, guests on VLAN 4, and so
on. On any other firewall they change the wrong interfaces (for example, `opt1`
is often a WAN) or create rules for networks that do not exist. Several also
ran commands OPNsense does not have (`configctl interface set ...`) or did
harmful things (static routes for directly connected networks, `pfctl -f` of
a stale ruleset). The general tools cover what they were for, and the agent
decides how to combine them:
- `routing_fix_dmz`, `routing_fix_all`, `routing_diagnostics`,
  `routing_create_intervlan_rules` (this one put every rule on `lan`): use
  `list_firewall_rules`, `interface_get_config` and `create_firewall_rule`.
- `interface_enable_intervlan_routing`, `interface_enable_intervlan_all`,
  `interface_configure_dmz`: use `interface_update_config` with
  `blockpriv`/`blockbogons`.
- `nat_fix_dmz`, `nat_quick_fix_dmz`, `nat_cleanup_dmz_fix`: these turned on
  hybrid NAT and added no-NAT rules between internal networks, which outbound
  NAT on the WAN never touches. Use the `nat_*` rule tools directly.
- `ssh_fix_dmz_routing`, `ssh_quick_dmz_fix`, `ssh_enable_intervlan_routing`,
  `ssh_fix_interface_blocking`, `ssh_check_nfs_connectivity`: use
  `ssh_execute` (e.g. `showmount -e <host>`).
- `get_guest_devices`, which treated `opt3`, `vlan4` or 10.0.4.x as the guest
  network: use `get_devices_by_interface`.
- Firewall presets `allow-minecraft`, `allow-nfs-tcp` and `allow-nfs-udp` (the
  last two defaulted to 10.0.6.0/24 to 10.0.0.14).
- The optional Postgres integration defaults `POSTGRES_HOST` to `localhost`,
  not 10.0.0.2.
### Removed (breaking)
- `cli_execute`, `cli_apply_changes`, `cli_check_nfs`, `cli_fix_dmz_routing`,
  `cli_fix_interface_blocking`, `cli_reload_firewall`, `cli_show_routing`: they ran
  commands through `diagnostics/command/execute`, `diagnostics/shell/exec`,
  `core/system/exec` and `system/console/exec`, then `firewall/filter/reconfigure`,
  none of which exist in any OPNsense release (checked 19.7 through 26.7.11), so
  every call failed. There was no SSH fallback despite the comment. Use the
  `ssh_*` tools for shell access and `routing_diagnostics` / `ssh_show_routing`
  for the routing table.
- `system_get_settings`, `system_update_firewall_settings`,
  `system_enable_intervlan_routing`: they read and wrote `system/settings/*` and
  `firewall/settings/*`, which do not exist. Block private / bogon networks is a
  per-interface setting (see the `interface_*` tools); there is no system-wide one.
- `routing_diagnostics` no longer runs a "system-level settings" check, which
  always failed for the same reason.
### Changed (breaking)
- Tools are now hidden from the tool list, and refused with a reason, when the
  connected firewall cannot serve them:
  - by **OPNsense release**: each tool's minimum is the first core release with
    every endpoint it needs (`TOOL_MIN_VERSIONS` in `src/utils/opnsense-version.ts`),
    e.g. VLAN tools 22.1.4, Unbound override tools 22.1.5, backups 23.7.6,
    DNSBL subscriptions 25.7.8;
  - by **plugin**: `haproxy_*` need os-haproxy, `acme_*` need os-acme-client
    (`TOOL_PLUGINS`). A plugin counts as missing only when its endpoint answers
    404. The firewall rule tools need core 24.1 or the older os-firewall plugin.
  - If the version or a plugin cannot be determined (e.g. a least-privilege API
    key), nothing is hidden.

### Added
- **Safety modes**: `OPNSENSE_READ_ONLY` and `OPNSENSE_DRY_RUN` environment variables to prevent an agent from making unintended changes to a production router.
  - `OPNSENSE_READ_ONLY=true` rejects every mutating API call and every non-whitelisted SSH command before it's sent, and hides write-capable tools from the MCP tool list.
  - `OPNSENSE_DRY_RUN=true` simulates mutating calls (logs intent, returns a synthetic success) instead of sending them.
  - Both are operator-only settings sourced from the environment; the `configure` tool cannot set or override them.
  - Enforced at the two lowest-level chokepoints used to reach the router (`OPNSenseAPIClient` and `SSHExecutor`), so coverage is uniform across all tools rather than per-tool.
  - New unit tests: `tests/unit/api-client-safety.test.ts`, `tests/unit/ssh-executor-safety.test.ts`.
  - See [CONFIGURATION.md](CONFIGURATION.md#safety-modes) for usage.

## [0.8.2] - 2025-01-23

### Fixed
- **NAT Implementation**: Complete rewrite using SSH/CLI approach since OPNsense doesn't expose NAT configuration through REST API
  - NAT API endpoints (`/api/firewall/nat/*`) don't exist in OPNsense
  - Implemented direct XML configuration manipulation via SSH
  - Full NAT control now available through MCP server

### Added
- SSH-based NAT management using `/conf/config.xml` manipulation
- XML parsing and building with `xml2js` package
- Interactive NAT testing tool (`test-nat-ssh.ts`)
- Comprehensive NAT documentation

### Changed
- `NATResource` completely rewritten for SSH mode
- MCP tool handlers updated to support SSH-based NAT operations
- Graceful fallback when SSH isn't configured

### Requirements
- NAT features now require SSH credentials in environment variables

## [0.8.1] - 2025-01-23

### Fixed
- **Critical: Firewall Rule Visibility** - Resolved issue where API-created rules were stored as "automation rules" and not visible
  - OPNsense segregates API-created rules separately from UI-created rules
  - Fixed by using `/firewall/filter/get` instead of `searchRule` endpoint
  - All 39+ existing automation rules now properly retrieved

### Changed
- `getAllRules()` now fetches from correct endpoint
- Rule retrieval includes both regular and automation rules
- Improved rule parsing for complex OPNsense structures

## [0.8.0] - 2025-01-22

### Added
- **SSH Executor**: Complete SSH/CLI execution capability for operations not available via API
  - Direct command execution on OPNsense
  - Configuration file manipulation
  - System-level operations
- **CLI Integration**: Execute any OPNsense CLI command via MCP
- Advanced routing diagnostics
- System configuration management

### Technical Details
- SSH2 client implementation with connection pooling
- Secure credential management via environment variables
- Command timeout and error handling

## [0.7.6] - 2025-01-22

### Added
- **Routing Diagnostics**: Comprehensive inter-VLAN routing analysis and auto-fix
  - Identifies interface-level blocking settings
  - Detects NAT interference with inter-VLAN traffic
  - Provides severity-based issue reporting
- **Auto-Fix Capabilities**: One-command routing issue resolution
  - Automatically fixes "Block private networks" settings
  - Creates necessary firewall rules
  - DMZ-specific optimizations with NFS support
- **Enhanced Interface Management**: Direct interface configuration control

### New MCP Tools
- `routing_diagnostics` - Comprehensive routing analysis
- `routing_fix_all` - Automatic issue resolution
- `routing_fix_dmz` - DMZ-specific quick fix

## [0.7.5] - 2025-01-21

### Fixed
- **Firewall Rule Persistence**: Enhanced apply changes mechanism
  - Multiple fallback methods for applying configuration
  - Reconfigure with savepoint support
  - Force filter reload capability

### Added
- Rule caching system for performance optimization
- Batch rule creation support
- Enhanced validation and error handling

## [0.7.0] - 2025-01-08

### Added
- **ARP Table Management**: Complete ARP table inspection and search
  - List all ARP entries with vendor information
  - Search by IP, MAC, interface, or hostname
  - VLAN-specific device discovery
  - Extensive MAC vendor database
- **Network Discovery**: Enhanced network device identification

### New MCP Tools
- `arp_list` - List all ARP entries
- `arp_search_ip` - Search by IP address
- `arp_search_mac` - Search by MAC address
- `arp_get_interface` - Get entries by interface
- `arp_find_vlan_devices` - Find VLAN devices
- `arp_get_statistics` - ARP table statistics

## [0.6.0] - 2024-12-15

### Added
- **HAProxy Support**: Load balancer configuration and management
- **Macro Recording**: Record and replay configuration sequences
- **Enhanced DNS Blocking**: Improved blocklist management

## [0.5.0] - 2024-12-01

### Added
- **DNS Blocklist Management**: Configure DNS filtering
- **DHCP Lease Management**: View and manage DHCP leases
- **Infrastructure as Code**: Configuration export/import

## [0.4.0] - 2024-11-15

### Added
- **Firewall Rule Management**: Complete CRUD operations for firewall rules
- **Backup and Restore**: Configuration backup functionality
- **Dual Transport Support**: STDIO for development, SSE for production

## [0.3.0] - 2024-11-01

### Added
- **VLAN Management**: Create and manage VLANs
- **Basic API Integration**: Core OPNsense API client
- **MCP Server Foundation**: Initial Model Context Protocol implementation

## [0.2.0] - 2024-10-15

### Added
- Initial project structure
- Basic OPNsense connection testing
- Environment configuration setup

## [0.1.0] - 2024-10-01

### Added
- Project initialization
- Basic documentation
- License and contribution guidelines