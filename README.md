# OPNSenseMCP-Reimagined

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An MCP (Model Context Protocol) server for managing an OPNsense firewall. It lets
AI assistants such as Claude read and change firewall rules, aliases, interfaces,
DHCP reservations, NAT and more through the OPNsense API.

OPNSenseMCP-Reimagined is an independent fork of [vespo92/OPNSenseMCP](https://github.com/vespo92/OPNSenseMCP) by VinSpo. It is not
affiliated with or endorsed by the OPNsense project or Deciso B.V.

## Why this fork

The original project is a great start, and this fork would not exist without it.
It parted ways for three reasons:

1. **It had fallen behind OPNsense.** An audit of every API path the server
   calls, checked against every OPNsense release from 19.7 to 26.7, found that
   many tools called endpoints that had moved or never existed:
   - The `cli_*` and `system_*` settings tools called endpoints that never existed.
   - ISC DHCP has been a plugin since 26.1.
   - Firewall savepoints left core after 26.1.
   - The interface tools read the global settings model, not the per-interface
     "Block private networks" flags they are about.
   - The ACME and backup tools used the wrong paths, and `list_backups` returned
     placeholder data.

   The audit script ships in [`scripts/api-audit`](scripts/api-audit), and
   `--check` can run in CI.
2. **Too many tools were written for one particular network.** Tools such as
   `routing_fix_dmz`, `nat_fix_dmz` and `ssh_enable_intervlan_routing` hard-coded
   a DMZ on `opt8`, specific 10.0.x.0/24 subnets and an NFS server address. On any
   other firewall they change the wrong interfaces; on one test system `opt1` is
   a WAN. This fork keeps general building blocks (rules, aliases, interface
   settings, NAT rules, SSH) and leaves the reasoning about a given network to
   the AI agent.
3. **Fixing it properly meant breaking changes.** 26 tools were removed, others
   changed behaviour, and tools are now hidden when the connected firewall cannot
   serve them (release too old, plugin not installed). That is a lot to put
   through upstream review at once, so the changes are collected here.
   [CHANGELOG.md](CHANGELOG.md) lists every one under 1.0.0.

Fixes that are not specific to this fork are offered upstream as pull requests
too. If the original project picks them up, so much the better.

### Thank you

Many thanks to **VinSpo ([@vespo92](https://github.com/vespo92))** for creating
OPNSenseMCP and publishing it under the MIT License. The architecture, the
resource layer, the safety modes and most of the tools in this fork are their
work. The original copyright notice is kept in [LICENSE](LICENSE), as the
license requires.

## Features

### 🧭 Version- and plugin-aware
- Detects the OPNsense release at startup and hides tools that release cannot serve
- Hides HAProxy / ACME tools when those plugins are not installed
- Every gate is the first release whose source has the endpoint (see `scripts/api-audit`)

### 🛡️ Roles and keys
- Roles (`viewer`, `operator`, `firewall-admin`, `dns-admin`, `admin`, or your own) limit which tools a client may use, per area and level
- A second, read-only API key for every tool that only looks, so the write key is used only for changes
- A script that creates, and after an update brings up to date, an OPNsense user with only the privileges a role needs (see [How a call is checked](#how-a-call-is-checked))

### 🔥 Firewall Management
- Create, read, update and delete firewall rules, including negated source/destination ("not local networks")
- Put a rule at a sequence or right before another one; floating rules and rules on several interfaces
- Rule categories: list, create, delete, and set them on rules by name; export the rules as CSV (26.1+)
- Rules in the order OPNsense evaluates them, with tier (automatic, floating, group, interface) and hit counters, and a list of enabled rules nothing has matched
- Firewall aliases (create, update, add/remove single entries), what each holds right now, and which aliases contain an address
- Block or allow an address right now through an external alias's live table, without changing the configuration
- Interface groups and their members
- Firewall log with filters, live pf states (exact filters, counts per gateway or host), and clearing states for one host or rule

### 🌐 NAT
- Outbound NAT rules, port forwards and the NAT mode (automatic/hybrid/manual/disabled); 1:1 NAT and NPTv6 rules are listed
- No-NAT exception rules
- The same tools on every supported release. Where a release keeps NAT outside the
  API (port forwards before 26.1, the NAT mode before 26.1.11), reads come from
  the config backup API and changes go over SSH, made by OPNsense's own config
  code so they land in its config history like a GUI edit

### 🛣️ Gateways and routing
- Gateways: status, settings (monitor IP, priority, weight, thresholds), disable/enable
- Gateway groups for failover and load balancing (26.7+)
- The kernel routing table; remove a stale route
- Reload an interface (e.g. renew a WAN's DHCP lease)

### ⬆️ Firmware and snapshots
- Check for updates, install minor updates and follow the progress (major upgrades stay in the GUI)
- ZFS boot-environment snapshots before risky changes

### 🩺 Status and diagnostics
- System status and alerts, CPU, memory and traffic history, busiest processes, and every service with its state; start, stop or restart a service
- OPNsense's log files, with filters on words, severity and age
- Error and drop counters and live bandwidth per interface, and the hosts using the most of it
- Ping, traceroute, a TCP port test and packet capture from the firewall, over the API (decoded packets, or a .pcap for Wireshark)
- WireGuard instances, peers and handshakes (private keys never returned); OpenVPN and IPsec sessions

### 🔍 Network
- ARP table inspection with vendor identification
- Hosts seen on the network, with or without a DHCP lease (OPNsense 25.7.11+)
- Interface overview and per-interface settings (block private/bogon networks, enable, MTU; OPNsense 26.7+)
- VLAN management

### 🖥️ Shell over SSH (optional)
- Run commands on the firewall for what the API does not cover
- Needs SSH credentials. Every other tool uses the API, except NAT changes on
  releases that keep NAT outside it (see [Supported OPNsense releases](#supported-opnsense-releases))

### 💬 Prompts
Four MCP prompts walk the agent through common jobs using the tools above:
`troubleshoot_blocked_traffic`, `safe_firewall_change`, `egress_review` and
`add_allow_rule`. They describe a method, not a network.

### 📊 Additional Capabilities
- Kea DHCP leases, subnets and static reservations
- DNS blocklist configuration, including the DNSBL allowlist, recorded DNS queries and statistics, and a blocklist test
- HAProxy load balancer (plugin), ACME certificates (plugin) and CrowdSec alerts and decisions (plugin, read only)
- Monit services, tests and alerts
- Configuration backups, plus the firewall's own config history, what changed between two revisions (secrets blanked), and revert
- Infrastructure as Code: plan, apply and destroy a set of VLANs and rules
- Macros: record a sequence of tool calls, replay it, or turn it into a new tool

## Supported OPNsense releases

**The four most recent community releases**, a rolling window of about two
years: today **25.1, 25.7, 26.1 and 26.7**. When a new release ships (YY.1 in
January, YY.7 in July) it joins the window and the oldest leaves it.

**Business Edition** releases are built on the community release before them,
so **BE 25.4, 25.10, 26.4 and 26.10** are supported the same way. We cannot
test them (they need a licence); reports are welcome.

Older releases may work: the server detects the release and hides tools it
cannot serve. They are not tested or fixed any more.

Every tool on every supported release:

<!-- support-matrix:start (generated by npm run docs:tools) -->
| | 25.1 | 25.7 | 26.1 ² | 26.7 |
|---|---|---|---|---|
| **Server** | ✅ | ✅ | ✅ | ✅ |
| **System health and services** | ✅ | ✅ | ✅ | ✅ |
| **Firewall rules**, other tools | ✅ | ✅ | ✅ | ✅ |
| Firewall rules: `export_firewall_rules` | — | — | ✅ | ✅ |
| **Firewall aliases** | ✅ | ✅ | ✅ | ✅ |
| **Firewall log and states** | ✅ | ✅ | ✅ | ✅ |
| **Log files** | ✅ | ✅ | ✅ | ✅ |
| **NAT**, other tools | ✅ | ✅ | ✅ | ✅ |
| NAT: `nat_list_outbound`, `nat_list_port_forwards` | ✅ ¹ | ✅ ¹ | ✅ | ✅ |
| NAT: `nat_get_mode`, `nat_analyze_config` | ✅ ¹ | ✅ ¹ | ✅ ¹ < 26.1.11 | ✅ |
| NAT: `nat_create_port_forward`, `nat_delete_port_forward` | SSH | SSH | ✅ | ✅ |
| NAT: `nat_set_mode` | SSH | SSH | SSH < 26.1.11 | ✅ |
| NAT: `nat_delete_outbound_rule` | ✅ / SSH ³ | ✅ / SSH ³ | ✅ | ✅ |
| **Interfaces and interface groups**, other tools | ✅ | ✅ | ✅ | ✅ |
| Interfaces and interface groups: `interface_get_config`, `interface_update_config` | — | — | — | ✅ |
| **VLANs** | ✅ | ✅ | ✅ | ✅ |
| **Devices (ARP and DHCP)**, other tools | ✅ | ✅ | ✅ | ✅ |
| Devices (ARP and DHCP): `list_discovered_hosts` | — | 25.7.11+ | ✅ | ✅ |
| **DHCP (Kea)** | ✅ | ✅ | ✅ | ✅ |
| **DNS blocklist**, other tools | ✅ | ✅ | ✅ | ✅ |
| DNS blocklist: `test_dns_blocklist`, `list_dnsbl_policies`, `update_dnsbl_allowlist`, `add_dnsbl_subscription`, `remove_dnsbl_subscription`, `update_dnsbl_subscription` | — | 25.7.8+ | ✅ | ✅ |
| **Gateways and routing**, other tools | ✅ | ✅ | ✅ | ✅ |
| Gateways and routing: `list_gateway_groups`, `create_gateway_group`, `update_gateway_group`, `delete_gateway_group` | — | — | — | ✅ |
| **Status and diagnostics** | ✅ | ✅ | ✅ | ✅ |
| **VPN sessions** | ✅ | ✅ | ✅ | ✅ |
| **Packet capture** | ✅ | ✅ | ✅ | ✅ |
| **Firmware and snapshots** | ✅ | ✅ | ✅ | ✅ |
| **Backups** | ✅ | ✅ | ✅ | ✅ |
| **Monit** | ✅ | ✅ | ✅ | ✅ |
| **HAProxy (os-haproxy plugin)**, other tools | plugin | plugin | plugin | plugin |
| HAProxy (os-haproxy plugin): `haproxy_certificate_list`, `haproxy_certificate_create` | ✅ | ✅ | ✅ | ✅ |
| **ACME (os-acme-client plugin)** | plugin | plugin | plugin | plugin |
| **CrowdSec (os-crowdsec plugin)** | plugin | plugin | plugin | plugin |
| **Shell over SSH (needs SSH credentials)** | SSH | SSH | SSH | SSH |
| **Infrastructure as code** | ✅ | ✅ | ✅ | ✅ |
| **Macros** | ✅ | ✅ | ✅ | ✅ |

✅ REST API · ✅ ¹ read from config.xml through the config backup API (no SSH) ·
SSH: needs SSH credentials (`OPNSENSE_SSH_*`) · plugin: needs that OPNsense
plugin · X.Y.Z+: from that patch release · —: not available, so the tool is hidden.
"< X.Y.Z" means only until that patch release, which moved it to the API.
² No test image exists for this release; it shares its code paths with the releases either side.
³ Rules made under Firewall > NAT > Outbound need SSH; Firewall > Automation > Source NAT rules use the API.
Business Edition 25.4, 25.10, 26.4, 26.10 behave like the community release each is built on
(25.4 → 25.1, 25.10 → 25.7, 26.4 → 26.1, 26.10 → 26.7).
<!-- support-matrix:end -->

## Installation

### Prerequisites
- Node.js 22 or 24 to run the server (Bun 1.1.39+ to develop on it)
- OPNsense 25.1 or newer, or Business Edition 25.4 or newer (see [Supported OPNsense releases](#supported-opnsense-releases)). Tools a release cannot serve are hidden
- API credentials for OPNsense: best a user with only the privileges the server needs, made with [`create-api-user.mjs`](#create-a-limited-api-user)
- SSH access (optional: the `ssh_*` tools, and NAT changes before 26.1 / the NAT mode before 26.1.11)

### Quick Start

This fork is not on npm (the `opnsense-mcp-server` package there is the original
project). Each [GitHub release](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/releases)
carries a built package that `npx` runs directly, with nothing to clone or build.
A patch (1.3.**1**) only fixes bugs, a minor release (1.**4**.0) adds tools, and only a
major release (**2**.0.0) can break your setup: see [Versions](ROADMAP.md#versions).

```bash
npx -y https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/releases/download/v1.4.3/opnsense-mcp-reimagined-1.4.3.tgz
```

Add it to Claude Code (read-only to start with; see Safety Modes below):

```bash
claude mcp add opnsense \
  -e OPNSENSE_HOST=https://your-opnsense-host \
  -e OPNSENSE_API_KEY=your-api-key -e OPNSENSE_API_SECRET=your-api-secret \
  -e OPNSENSE_CA_PATH=/path/to/opnsense-ca.pem -e OPNSENSE_READ_ONLY=true \
  -- npx -y https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/releases/download/v1.4.3/opnsense-mcp-reimagined-1.4.3.tgz
```

`OPNSENSE_CA_PATH` is the certificate the firewall's web GUI certificate is
issued by, exported as PEM from System > Trust > Authorities (or the GUI
certificate itself, if it is self-signed). The host name in `OPNSENSE_HOST`
must be one the certificate names. See [CONFIGURATION.md](CONFIGURATION.md#tls).

#### Where the keys go

Two ways, which you can mix (from 1.4.2):

1. **In the MCP client's config**, as above: each setting is an environment
   variable (`-e` for Claude Code, `env` in `claude_desktop_config.json` or
   `.mcp.json`). Simple, but those files are often shared, copied between
   projects, committed or read by the agents working there.
2. **In a settings file of their own** (recommended): a JSON object of the
   same `OPNSENSE_*` settings, readable only by you, and in the client's
   config just its path:

   ```bash
   mkdir -p -m 700 ~/.config/opnsense-mcp
   cat > ~/.config/opnsense-mcp/opnsense-mcp.json <<'JSON'
   {
     "OPNSENSE_HOST": "https://your-opnsense-host",
     "OPNSENSE_API_KEY": "your-api-key",
     "OPNSENSE_API_SECRET": "your-api-secret",
     "OPNSENSE_CA_PATH": "/path/to/opnsense-ca.pem"
   }
   JSON
   chmod 600 ~/.config/opnsense-mcp/opnsense-mcp.json

   claude mcp add opnsense \
     -e OPNSENSE_MCP_CONFIG=~/.config/opnsense-mcp/opnsense-mcp.json -e OPNSENSE_READ_ONLY=true \
     -- npx -y <release .tgz URL as above>
   ```

   A setting given in the environment wins over the file, so existing configs
   keep working and you can move the keys one at a time. On Linux and macOS
   the server refuses to start if group or others may read or change the
   file. Keep it outside the folders the agent works in. Details:
   [Settings file](CONFIGURATION.md#settings-file).

For Claude Desktop, see [Usage with Claude Desktop](#usage-with-claude-desktop).

#### Create a limited API user

[`create-api-user.mjs`](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/releases/download/v1.4.3/create-api-user.mjs) creates an OPNsense
user, a group with only the privileges the chosen features or [role](docs/ROLES.md)
need, and an API key, which it prints once. It is one file that needs only
Node.js. Each release carries its own copy: download the one of the release you
run, because a newer server can need other privileges. Run it yourself, with an
administrator's API key that you remove afterwards:

```bash
curl -fsSLO https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/releases/download/v1.4.3/create-api-user.mjs
export OPNSENSE_HOST=https://your-opnsense-host
read -rsp 'Admin API key: ' OPNSENSE_ADMIN_KEY; echo
read -rsp 'Admin API secret: ' OPNSENSE_ADMIN_SECRET; echo
export OPNSENSE_ADMIN_KEY OPNSENSE_ADMIN_SECRET

node create-api-user.mjs --name mcp --role viewer --dry-run    # the privileges; contacts nothing
node create-api-user.mjs --name mcp --role viewer              # prints the key and OPNSENSE_ROLE
```

**After updating the server**, a new release can need privileges an older user
lacks; the changelog says so. Download the script of the new release, from the
same place with the new version in the link, and run it again with the same options plus `--update`. It sets the user's privileges
to what they need now, shows what it added and removed, and keeps the user
and its keys:

```bash
node create-api-user.mjs --name mcp --role viewer --update --dry-run   # what would change
node create-api-user.mjs --name mcp --role viewer --update
```

**Without the script:** [docs/PERMISSIONS.md](docs/PERMISSIONS.md#privileges-per-role)
lists the exact privileges of each role for each OPNsense release, so you can
create the group and user by hand in System > Access, or check what the script
did. Use the list of the release you run. It also lists the privileges per
feature and what each one allows.

#### From source

1. Clone and build:
```bash
git clone https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined.git
cd OPNSenseMCP-Reimagined
npm install
npm run build
```

2. Run it with your settings in the environment, e.g. from a `.env` file (see
   [CONFIGURATION.md](CONFIGURATION.md) for every setting):
```bash
node --env-file=.env dist/index.js
```

### ⚠️ Safety Modes (read this before pointing at a production router)

By default this server can make live, immediate changes to your firewall —
add/delete rules, change NAT, restart services, run whitelisted shell
commands over SSH. Two environment variables (operator-only — a tool call
can never set or override them) add a safety net:

| Variable | Effect |
|----------|--------|
| `OPNSENSE_READ_ONLY=true` | Every mutating API call and every non-read-only SSH command is rejected before it's sent. An SSH command counts as read-only only if it is one simple command (no `;`, `|`, `&&`, `$(...)`, redirection) whose binary, flags and operands are all on an allowlist of ones that only show state. Write-capable tools are also hidden from the tool list, so the model never sees them as an option. |
| `OPNSENSE_DRY_RUN=true` | Mutating calls are simulated instead of sent — you get a log line and a synthetic success response describing what *would* have happened, with no request reaching the router. |

Both are enforced at the two lowest-level chokepoints this server uses to
reach the router — the API client and the SSH executor — so they apply
uniformly across every tool, not on a per-tool basis. If both are set,
`OPNSENSE_READ_ONLY` wins.

```bash
# First time pointing this at a real router? Start here:
OPNSENSE_READ_ONLY=true

# Once you trust it, watch what it would do before going live:
OPNSENSE_DRY_RUN=true

# Remove both once you're confident.
```

See [CONFIGURATION.md](CONFIGURATION.md#safety-modes) for the config
reference, or [docs/features/safety-modes.md](docs/features/safety-modes.md)
for how it works under the hood.

### How a call is checked

Every tool call passes these gates in this order. The first one that says no
stops the call, and nothing is sent to the firewall.

```mermaid
flowchart TD
  call([Tool call]) --> ro{"OPNSENSE_READ_ONLY<br/>and the tool changes something?"}
  ro -- yes --> stop1[Refused]
  ro -- no --> ver{"This OPNsense release,<br/>plugin and SSH support it?"}
  ver -- no --> stop2[Refused: says what is missing]
  ver -- yes --> role{"OPNSENSE_ROLE permits<br/>its area and level?"}
  role -- no --> stop3[Refused: names the permission]
  role -- yes --> args{Arguments match<br/>the tool's schema?}
  args -- no --> stop4[Refused: names the argument]
  args -- yes --> key["Key: a read-only tool uses<br/>OPNSENSE_READ_API_KEY, if set"]
  key --> req{"Each request: does the role<br/>permit this API call?"}
  req -- no --> stop5[Refused]
  req -- yes --> mode{"The request changes something?"}
  mode -- "yes, OPNSENSE_READ_ONLY" --> stop8[Refused]
  mode -- "yes, OPNSENSE_DRY_RUN" --> sim[Simulated: what would be sent]
  mode -- "no, or neither is set" --> fw
  subgraph opnsense [On the firewall]
    fw{"The API user's privileges<br/>cover this page?"} -- no --> stop6[403 from OPNsense]
    fw -- yes --> deny{"A change, and the user has<br/>Deny config write?"}
    deny -- yes --> stop7[Refused by OPNsense]
    deny -- no --> done([Done])
  end
```

The checks in this server limit what a client of it can do. They don't limit
what someone holding the API key can do: they can call the firewall directly.
So for the same limits to hold on the firewall too, give the server an
OPNsense user with only the privileges its role needs. Both are then enforced,
here and on the firewall:

```bash
node create-api-user.mjs --name dns-team --role dns-admin
```

The script prints the API key and the matching `OPNSENSE_ROLE`. A second key
for reads (`OPNSENSE_READ_API_KEY`) keeps the write key out of every call that
only looks. OPNsense has no "view only" privilege: a privilege covers a page
for reading and changing alike, and "Deny config write" only stops saves. So
the read key can still operate some things, such as stopping a service, if
someone uses it directly. The server's read tools send only reads and its
answers carry no secrets;
[docs/PERMISSIONS.md](docs/PERMISSIONS.md#read-only-users) lists what the key
itself can still do. See [docs/ROLES.md](docs/ROLES.md) for the roles and
[docs/PERMISSIONS.md](docs/PERMISSIONS.md) for the privileges.

## Usage with Claude Desktop

Add to your Claude Desktop configuration (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "opnsense": {
      "command": "npx",
      "args": ["-y", "https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/releases/download/v1.4.3/opnsense-mcp-reimagined-1.4.3.tgz"],
      "env": {
        "OPNSENSE_HOST": "https://your-opnsense:port",
        "OPNSENSE_API_KEY": "your-key",
        "OPNSENSE_API_SECRET": "your-secret",
        "OPNSENSE_CA_PATH": "/path/to/opnsense-ca.pem"
      }
    }
  }
}
```

With the keys in a settings file (see [Where the keys go](#where-the-keys-go)),
`env` holds only its path: `"env": { "OPNSENSE_MCP_CONFIG": "~/.config/opnsense-mcp/opnsense-mcp.json" }`.
The server expands a leading `~/` itself.

From a source checkout, use `"command": "node"` with `"args": ["/path/to/OPNSenseMCP-Reimagined/dist/index.js"]` instead.

## Common Use Cases

Tools are building blocks: the agent combines them for the task at hand.

### Find why traffic between two networks is blocked
Use the `troubleshoot_blocked_traffic` prompt, or the same steps by hand:
```javascript
// What the firewall did with the traffic, and which rule decided
await mcp.call('get_firewall_log', { host: '192.168.10.5', action: 'block' });
// The rules in evaluation order: a group or floating block beats an interface pass
await mcp.call('list_firewall_rule_order', { interface: 'opt1' });
// Whether the receiving interface drops private or bogon sources
await mcp.call('interface_get_config', { interfaceName: 'opt1' });
```

### Check the WANs and pending updates
```javascript
await mcp.call('get_gateway_status', {});
await mcp.call('get_firmware_status', {});
await mcp.call('ping_host', { host: '9.9.9.9', seconds: 5 });
```

### Update with a way back
```javascript
await mcp.call('check_firmware_updates', {});
await mcp.call('create_snapshot', { note: 'before update' });
await mcp.call('update_firmware', {});
await mcp.call('get_firmware_update_progress', {});   // repeat until done (or reboot)
```

### Allow one service between two networks
```javascript
await mcp.call('create_firewall_rule', {
  action: 'pass',
  interface: 'opt1',
  direction: 'in',
  protocol: 'TCP',
  source: '192.168.10.0/24',
  destination: '192.168.1.10',
  destinationPort: '2049',
  description: 'NFS from lab to NAS'
});
```

## MCP Tools Reference

The full list, with the OPNsense release or plugin each tool needs and whether
it writes, is in **[docs/TOOLS.md](docs/TOOLS.md)** (generated from the source
by `npm run docs:tools`). Tools the connected firewall cannot serve are hidden
automatically. Main groups:

- **Firewall rules:** `list_firewall_rules`, `list_firewall_rule_order`, `get_firewall_rule`,
  `create_firewall_rule`, `update_firewall_rule`, `delete_firewall_rule`, `toggle_firewall_rule`
- **Aliases and groups:** `list_firewall_aliases`, `get_alias_contents`, `find_aliases_for_ip`,
  `create_firewall_alias`, `update_firewall_alias`,
  `list_interface_groups`
- **Log and states:** `get_firewall_log`, `list_firewall_states`, `clear_firewall_states`
- **NAT:** `nat_list_outbound`, `nat_list_port_forwards`, `nat_list_one_to_one`, `nat_list_npt`,
  `nat_get_mode`, `nat_set_mode`, `nat_create_outbound_rule`, `nat_create_port_forward`
- **Interfaces and VLANs:** `interface_list_overview`, `interface_get_config`, `interface_update_config`,
  `list_vlans`, `create_vlan`
- **Devices and DHCP:** `list_discovered_hosts`, `list_arp_entries`, `list_kea_leases`, `list_kea_reservations`,
  `create_kea_reservation`
- **Gateways and routing:** `list_gateways`, `update_gateway`, `list_gateway_groups`, `list_routes`,
  `reload_interface`
- **Firmware:** `get_firmware_status`, `check_firmware_updates`, `update_firmware`,
  `get_firmware_update_progress`, `create_snapshot`
- **System and logs:** `get_system_status`, `get_system_health`, `get_top_processes`, `list_services`, `read_log`
- **Status and diagnostics:** `get_gateway_status`, `get_interface_statistics`, `get_interface_traffic`,
  `get_top_talkers`, `ping_host`, `traceroute_host`, `port_probe`, `capture_packets`, `start_packet_capture`
- **VPN:** `get_wireguard_status`, `list_openvpn_sessions`, `list_ipsec_sessions`
- **DNS:** `search_dns_queries`, `get_dns_stats`, `test_dns_blocklist`, `reverse_lookup`, `block_domain`,
  `unblock_domain`, `list_dns_blocklist`
- **Backups:** `create_backup`, `list_backups`, `restore_backup`
- **Shell (needs SSH):** `ssh_execute`, `ssh_show_routing`, `ssh_show_pf_rules`, `ssh_system_status`

## Documentation

- [docs/TOOLS.md](docs/TOOLS.md): every tool, its inputs and what it needs (generated from the source)
- [CONFIGURATION.md](CONFIGURATION.md): every setting
- [docs/PERMISSIONS.md](docs/PERMISSIONS.md): the OPNsense privileges each feature needs, and a script that creates the API user
- [docs/features/safety-modes.md](docs/features/safety-modes.md): how read-only and dry-run are enforced
- [ROADMAP.md](ROADMAP.md): what the coming releases are for
- [CHANGELOG.md](CHANGELOG.md) and [CONTRIBUTING.md](CONTRIBUTING.md)

## Testing

```bash
npm test            # Jest: unit tests with a mocked OPNsense client, no firewall needed
npm run test:coverage
```

The suite includes a contract test (`tests/core/tool-contract.test.ts`) that
starts the server and checks every advertised tool: it has a handler, a valid
schema with its required arguments declared, correct version gates, and write
tools are hidden in read-only mode. `docs/TOOLS.md` is checked against the
code too.

Testing against a real firewall is up to you: run your build with
`OPNSENSE_READ_ONLY=true` or `OPNSENSE_DRY_RUN=true` first.

### Tested releases

Before every release, the lab suites below run against the built package on a
test VM for each supported OPNsense release (25.1, 25.7 and 26.7), each updated
to its latest patch first. A release is not made until they all pass. The
**Tested on** section of each
[release's notes](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/releases)
lists the exact OPNsense versions and patch levels, the results per suite, and
what was not tested.

26.1 has no nano image to build a VM from. Its code paths are the ones tested
on 25.x (NAT mode until 26.1.11) and 26.7 (everything else).

**How.** The VMs run the official OPNsense *nano* image of that release
(unpatched x.y.0) on Proxmox. A first-boot script on the serial console assigns
a single WAN interface by DHCP (no LAN, so no DHCP server leaks onto the host
network), opens the API to one test workstation, and creates an API key. A
local harness then drives the built server over stdio:

1. **Reads**: every read tool with `OPNSENSE_READ_ONLY=true`.
2. **Dry run**: write tools with `OPNSENSE_DRY_RUN=true` must say what they would do and send nothing.
3. **Packet capture**: start, list, view, stop, download and delete a capture.
4. **Real writes**: create, change and delete throwaway objects: an alias (and
   its live pf table), a firewall rule (update, toggle), a Kea reservation, a
   port forward, an outbound NAT rule, a DNSBL allowlist entry, a snapshot, and
   on the VMs also the NAT mode, a gateway edit, a gateway group and an
   interface reload. On 25.x the port forward and NAT mode go over SSH, and a
   separate check confirms the rest of config.xml is byte-for-byte unchanged.
   Each result is checked through the OPNsense API directly, not through the
   MCP, and the run fails if anything is left behind.

What differs between releases is in the matrix under [Supported OPNsense releases](#supported-opnsense-releases).

**Bugs these runs found, all fixed:**
- Before 26.1, NAT changes over SSH rebuilt the whole config.xml through an XML
  library that drops attributes (the `uuid` of every MVC item, among others), which
  would have damaged the configuration. Changes are now made by OPNsense's own
  `write_config()` on the firewall, and the config is otherwise left untouched.
- Before 26.1, `nat_list_outbound` missed the rules made under Firewall > NAT >
  Outbound (the API only has the Automation > Source NAT ones), and
  `nat_set_mode` wrote "manual" where OPNsense expects "advanced".
- 24.x answers an unknown API endpoint with HTTP 400, not 404, so the plugin
  probes thought HAProxy and ACME were installed, and NAT tools called a
  port-forward API that 24.x does not have.
- `nat_create_outbound_rule` failed on 24.x/25.x: it sent an empty `target`, which they require.
- `update_gateway` refused a dynamic gateway that had never been edited; it now stores it as the GUI does.
- `list_firewall_rule_order` dropped single-interface rules on 25.1.5 – 26.1.0,
  where `search_rule` without an interface returns only floating rules.
- On 26.x, `update_firewall_rule` and the toggles failed: `getRule` returns an
  `audit` field that `setRule` rejects. Updates now send only the changed fields.
- From 26.1.11 the NAT API hides manual outbound rules while the NAT mode is
  automatic or disabled, so `nat_list_outbound` did not show them and deleting one
  by description failed. They are now listed from the config backup, marked inactive.
- `list_snapshots` failed on 26.7.11 without ZFS, which answers with null rows.
- `nat_create_port_forward`/`nat_create_outbound_rule` created rules **enabled**
  when asked for `enabled: false` as a JSON boolean.

## Development

### Building from Source

The lockfile is `bun.lock`, and CI installs and builds with
[Bun](https://bun.sh). The package scripts run under Node, so the `npm`/`npx`
commands in [CONTRIBUTING.md](CONTRIBUTING.md) (`npm test`,
`npx tsc --noEmit`, `npm run docs:tools`) work the same as their `bun run`
forms. Install with Bun, though: `npm install` ignores `bun.lock` and resolves
the ranges in `package.json` afresh. The published package is plain Node
(`node dist/index.js`), so Bun is only needed to work *on* the project.

The server's own dependencies are pinned to exact versions, the ones the lab
suites ran with. npm cannot lock the packages those pull in when it installs
from a release file: it ignores a lock file there. So those take the newest
version their ranges allow. For a fully locked install, build from source with
`bun install --frozen-lockfile`.

```bash
git clone https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined.git
cd OPNSenseMCP-Reimagined
bun install
bun run build
bun run test
```

There is no `package-lock.json`. CI runs `bun install --frozen-lockfile`, so
commit `bun.lock` alongside any `package.json` change.

### Project Structure
```
OPNSenseMCP-Reimagined/
├── src/
│   ├── index.ts              # MCP server: start-up, transports, dispatch
│   ├── features/             # one module per area: its tools, what each needs and changes
│   ├── api/client.ts         # OPNsense API client; read-only and dry-run are enforced here
│   ├── resources/            # one module per OPNsense area
│   │   ├── firewall/         #   rules, rule order, aliases, interface groups, NAT
│   │   ├── network/          #   interfaces, ARP, VLAN (IaC)
│   │   ├── routing/          #   gateways and gateway groups
│   │   ├── services/         #   Kea and leases, DNS blocklist, HAProxy, ACME, Monit, WireGuard
│   │   ├── diagnostics/      #   firewall log, states, packet capture, status
│   │   ├── system/           #   firmware and snapshots
│   │   ├── backup/           #   config backups and history
│   │   └── ssh/              #   SSH executor (also enforces the safety modes)
│   ├── deployment/           # iac_* tools: plan
│   ├── execution/            #   apply
│   ├── state/                #   deployment state (~/.opnsense-mcp/state)
│   ├── macro/                # macro_* tools
│   ├── prompts/              # MCP prompts
│   ├── transports/           # stdio, SSE, Streamable HTTP
│   └── utils/                # version gates and support matrix, logger, helpers
├── tests/
│   ├── features/             # Jest, per feature, with a mocked OPNsense client
│   ├── core/                 # shared code, and contract tests over every registered tool
│   ├── fixtures/             # pinned tool definitions and answers, per feature
│   └── integration/          # HTTP transports against a real firewall; skipped without OPNSENSE_* settings
├── scripts/
│   ├── create-api-user.mjs   # creates an API user with only the privileges it needs
│   ├── api-audit/            # checks every API path against the OPNsense source
│   └── docs/                 # generates docs/TOOLS.md, the support matrix above and the tables in docs/PERMISSIONS.md
├── docs/                     # TOOLS.md (generated), PERMISSIONS.md, features/safety-modes.md
├── Dockerfile, docker-compose.sse.yml   # HTTP transport in a container
└── CONFIGURATION.md, CHANGELOG.md, CONTRIBUTING.md, ROADMAP.md
```

## Troubleshooting

### API Authentication Failed
- Verify API key and secret are correct
- Ensure API access is enabled in OPNsense
- Check firewall rules allow API access

### SSH Connection Failed
- Verify the `OPNSENSE_SSH_*` settings
- "SSH host key ... is not known": pin the fingerprint shown in the error with
  `OPNSENSE_SSH_HOST_KEY` after checking it on the firewall, or `ssh` to the
  firewall once so it is in known_hosts. See [CONFIGURATION.md](CONFIGURATION.md#host-key)
- Ensure SSH is enabled on OPNsense
- Check user has appropriate privileges

### NAT Features Not Working
- Before 26.1 (port forwards, GUI outbound rules) and 26.1.11 (NAT mode), NAT is read from the config backup
  API: the API key needs the "Diagnostics: Configuration History" privilege (or configure SSH)
- Changing them on those releases needs SSH: set `OPNSENSE_SSH_HOST`, `OPNSENSE_SSH_USERNAME` and
  `OPNSENSE_SSH_KEY_PATH` (or `OPNSENSE_SSH_PASSWORD`). Port forwards made this way need a unique description

## Contributing

Pull requests are welcome: new tools, support for more of the OPNsense API or
its plugins, prompts for common jobs, bug fixes, and reports of anything that
behaves differently on your release. Good places to start:

- Endpoints OPNsense has that no tool uses yet (`npm run audit:api` lists what the tools call)
- Write support where only reads exist today (WireGuard, gateways, Unbound overrides)
- Plugins that are not covered (os-wireguard before 24.1, os-frr, os-crowdsec, ...)

Keep tools general: take networks, interfaces and hosts as arguments, never as
defaults from one particular network. Gate every new endpoint on the first
release that has it.

Rolling the support window (January and July): update `SUPPORTED_RELEASES`,
`SUPPORTED_BUSINESS_RELEASES` and `TESTED_RELEASES` in
`src/utils/opnsense-version.ts`, then `npm run docs:tools` regenerates the
matrix above and `docs/TOOLS.md`. [CONTRIBUTING.md](CONTRIBUTING.md) has the details.

## License

MIT License: see [LICENSE](LICENSE).

The original work is Copyright (c) 2024 VinSpo, and changes made in this fork
are Copyright (c) 2026 Carl Johnson. Both notices, and the full MIT permission
notice, must stay with any copy or substantial portion of this software.

## Support

- **Issues with this fork**: [GitHub Issues](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues)
- **The original project**: [vespo92/OPNSenseMCP](https://github.com/vespo92/OPNSenseMCP)

## Acknowledgments

- Forked from [OPNSenseMCP](https://github.com/vespo92/OPNSenseMCP) by VinSpo ([@vespo92](https://github.com/vespo92)). Thank you!
- Built for use with [Anthropic's Claude](https://claude.ai)
- Implements the [Model Context Protocol](https://modelcontextprotocol.io)
- Designed for [OPNsense](https://opnsense.org) firewall

---

**Fork of**: OPNSenseMCP 0.11.0 | **Supports**: OPNsense 25.1 – 26.7, Business Edition 25.4 – 26.10 | **Last Updated**: December 2026
