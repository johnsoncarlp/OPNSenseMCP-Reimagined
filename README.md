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
   [CHANGELOG.md](CHANGELOG.md) lists every one under *Unreleased*.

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

### 🔥 Firewall Management
- Create, read, update and delete firewall rules, including negated source/destination ("not local networks")
- Firewall aliases (create, update, add/remove single entries)
- Interface groups and their members
- Firewall log with filters, and live pf states

### 🌐 NAT Configuration (SSH-based)
- Outbound NAT rule management
- NAT mode control (automatic/hybrid/manual/disabled)
- No-NAT exception rules
- Direct XML configuration manipulation

### 🔍 Network
- ARP table inspection with vendor identification
- Interface overview and per-interface settings (block private/bogon networks, enable, MTU; OPNsense 26.7+)
- VLAN management

### 🖥️ SSH/CLI Execution
- Direct command execution on OPNsense
- Configuration file manipulation
- System-level operations not available via API
- Service management and restarts

### 📊 Additional Capabilities
- Kea DHCP subnets and static reservations
- DNS blocklist configuration
- HAProxy load balancer support
- Configuration backups, plus the firewall's own config history and revert
- Infrastructure as Code support

## Installation

### Prerequisites
- Node.js 18+ to run the server (Bun 1.1.39+ to develop on it)
- OPNsense firewall: tested on 26.7. Older releases work, but tools they cannot serve are hidden
- API credentials for OPNsense
- SSH access (optional, for advanced features)

### Quick Start

This fork is not published to npm. The `opnsense-mcp-server` package on npm is
the original project. Install from source:

1. Clone and build:
```bash
git clone https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined.git
cd OPNSenseMCP-Reimagined
npm ci
npm run build
```

2. Create a `.env` file with your credentials:
```bash
# Required
OPNSENSE_HOST=https://your-opnsense-host:port
OPNSENSE_API_KEY=your-api-key
OPNSENSE_API_SECRET=your-api-secret
OPNSENSE_VERIFY_SSL=false

# Optional - for SSH features
OPNSENSE_SSH_HOST=your-opnsense-host
OPNSENSE_SSH_USERNAME=root
OPNSENSE_SSH_PASSWORD=your-password
# Or use SSH key
# OPNSENSE_SSH_KEY_PATH=~/.ssh/id_rsa

# Recommended for a new/production router — see "Safety Modes" below
# OPNSENSE_READ_ONLY=true
```

3. Start the MCP server:
```bash
node dist/index.js
```

### ⚠️ Safety Modes (read this before pointing at a production router)

By default this server can make live, immediate changes to your firewall —
add/delete rules, change NAT, restart services, run whitelisted shell
commands over SSH. Two environment variables (operator-only — a tool call
can never set or override them) add a safety net:

| Variable | Effect |
|----------|--------|
| `OPNSENSE_READ_ONLY=true` | Every mutating API call and every non-read-only SSH command is rejected before it's sent. Write-capable tools are also hidden from the tool list, so the model never sees them as an option. |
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

### Quick Start with Bun (Faster)

[Bun](https://bun.sh) provides significantly faster startup times and better performance.

1. Install Bun (if not already installed):
```bash
curl -fsSL https://bun.sh/install | bash
```

2. Clone and install:
```bash
git clone https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined.git
cd OPNSenseMCP-Reimagined
bun install
```

3. Create your `.env` file (same as above)

4. Run with Bun:
```bash
# Development with hot reload
bun run dev:bun

# Production
bun run start:bun
```

### Using Bun with Claude Desktop

```json
{
  "mcpServers": {
    "opnsense": {
      "command": "bun",
      "args": ["run", "/path/to/OPNSenseMCP-Reimagined/src/index.ts"],
      "env": {
        "OPNSENSE_HOST": "https://your-opnsense:port",
        "OPNSENSE_API_KEY": "your-key",
        "OPNSENSE_API_SECRET": "your-secret",
        "OPNSENSE_VERIFY_SSL": "false"
      }
    }
  }
}
```

## Usage with Claude Desktop (Node)

Add to your Claude Desktop configuration (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "opnsense": {
      "command": "node",
      "args": ["/path/to/OPNSenseMCP-Reimagined/dist/index.js"],
      "env": {
        "OPNSENSE_HOST": "https://your-opnsense:port",
        "OPNSENSE_API_KEY": "your-key",
        "OPNSENSE_API_SECRET": "your-secret",
        "OPNSENSE_VERIFY_SSL": "false"
      }
    }
  }
}
```

## Common Use Cases

Tools are building blocks: the agent combines them for the task at hand.

### Find why traffic between two networks is blocked
```javascript
// The rules, then whether the receiving interface drops private or bogon sources
await mcp.call('list_firewall_rules', {});
await mcp.call('interface_get_config', { interfaceName: 'opt1' });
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

Tools the connected firewall cannot serve (too old a release, or a missing
plugin) are hidden automatically. Main groups:

- **Firewall rules:** `list_firewall_rules`, `get_firewall_rule`, `find_firewall_rules`,
  `create_firewall_rule`, `update_firewall_rule`, `delete_firewall_rule`, `toggle_firewall_rule`
- **Devices:** `list_arp_entries`, `find_arp_by_ip`, `find_arp_by_mac`
- **Interfaces and VLANs:** `interface_list_overview`, `interface_get_config`, `interface_update_config`,
  `list_vlans`, `create_vlan`
- **NAT:** `nat_list_outbound`, `nat_get_mode`, `nat_set_mode`, `nat_create_outbound_rule`
- **DNS blocklist:** `block_domain`, `unblock_domain`, `list_dns_blocklist`
- **Backups:** `create_backup`, `list_backups`, `restore_backup`
- **Shell (needs SSH):** `ssh_execute`, `ssh_show_routing`, `ssh_show_pf_rules`, `ssh_system_status`

For a complete list, see [docs/api/mcp-tools.md](docs/api/mcp-tools.md).

## Documentation

- [Quick Start Guide](docs/guides/quick-start.md)
- [Configuration Guide](docs/guides/configuration.md)
- [NAT Management](docs/features/nat.md)
- [SSH/CLI Execution](docs/features/ssh.md)
- [Firewall Rules](docs/features/firewall.md)
- [Safety Modes (Dry-Run & Read-Only)](docs/features/safety-modes.md)
- [Troubleshooting](docs/guides/troubleshooting.md)

## Testing

The repository includes comprehensive testing utilities:

```bash
# Test NAT functionality
npx tsx scripts/test/test-nat-ssh.ts

# Test firewall rules
npx tsx scripts/test/test-rules.ts

# Test routing diagnostics
npx tsx scripts/test/test-routing.ts

# Run all tests
npm test
```

## Development

### Building from Source

This repo uses [Bun](https://bun.sh) as its development toolchain (install,
build, tests). The published package is still plain Node — it is consumed as
`node dist/index.js` — so Bun is only needed to work *on* the project, not to
run it.

```bash
git clone https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined.git
cd OPNSenseMCP-Reimagined
bun install
bun run build
bun run test
```

The lockfile is `bun.lock`; there is no `package-lock.json`. CI runs
`bun install --frozen-lockfile`, so commit `bun.lock` alongside any
`package.json` change.

### Project Structure
```
OPNSenseMCP-Reimagined/
├── src/                 # Source code
│   ├── api/            # API client
│   ├── resources/      # Resource implementations
│   └── index.ts        # MCP server entry
├── docs/               # Documentation
├── scripts/            # Utility scripts
│   ├── test/          # Test scripts
│   ├── debug/         # Debug utilities
│   └── fixes/         # Fix scripts
└── dist/               # Build output
```

## Troubleshooting

### API Authentication Failed
- Verify API key and secret are correct
- Ensure API access is enabled in OPNsense
- Check firewall rules allow API access

### SSH Connection Failed
- Verify SSH credentials in `.env`
- Ensure SSH is enabled on OPNsense
- Check user has appropriate privileges

### NAT Features Not Working
- NAT management requires SSH access
- Add SSH credentials to environment variables
- Test with: `npx tsx scripts/test/test-nat-ssh.ts`

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

MIT License: see [LICENSE](LICENSE).

The original work is Copyright (c) 2024 VinSpo, and changes made in this fork
are Copyright (c) 2026 Carl Johnson. Both notices, and the full MIT permission
notice, must stay with any copy or substantial portion of this software.

## Support

- **Issues with this fork**: [GitHub Issues](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues)
- **The original project**: [vespo92/OPNSenseMCP](https://github.com/vespo92/OPNSenseMCP)
- **Documentation**: [Full Documentation](docs/)

## Acknowledgments

- Forked from [OPNSenseMCP](https://github.com/vespo92/OPNSenseMCP) by VinSpo ([@vespo92](https://github.com/vespo92)). Thank you!
- Built for use with [Anthropic's Claude](https://claude.ai)
- Implements the [Model Context Protocol](https://modelcontextprotocol.io)
- Designed for [OPNsense](https://opnsense.org) firewall

---

**Fork of**: OPNSenseMCP 0.11.0 | **Tested against**: OPNsense 26.7 | **Last Updated**: December 2026
