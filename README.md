# OPNsense MCP Server

[![npm version](https://badge.fury.io/js/opnsense-mcp-server.svg)](https://www.npmjs.com/package/opnsense-mcp-server)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A Model Context Protocol (MCP) server for comprehensive OPNsense firewall management. This server enables AI assistants like Claude to directly manage firewall configurations, diagnose network issues, and automate complex networking tasks.

## Features

### 🔥 Firewall Management
- Complete CRUD operations for firewall rules
- Proper handling of API-created "automation rules"
- Inter-VLAN routing configuration
- Batch rule creation and management
- Enhanced persistence with multiple fallback methods

### 🌐 NAT Configuration (SSH-based)
- Outbound NAT rule management
- NAT mode control (automatic/hybrid/manual/disabled)
- No-NAT exception rules for inter-VLAN traffic
- Automated DMZ NAT issue resolution
- Direct XML configuration manipulation

### 🔍 Network Diagnostics
- Comprehensive routing analysis
- ARP table inspection with vendor identification
- Interface configuration management
- Network connectivity troubleshooting
- Auto-fix capabilities for common issues

### 🖥️ SSH/CLI Execution
- Direct command execution on OPNsense
- Configuration file manipulation
- System-level operations not available via API
- Service management and restarts

### 📊 Additional Capabilities
- VLAN management
- DHCP lease viewing and management
- DNS blocklist configuration
- HAProxy load balancer support
- Configuration backup and restore
- Infrastructure as Code support

## Installation

### Prerequisites
- Node.js 18+ to run the server (Bun 1.1.39+ to develop on it)
- OPNsense firewall (v24.7+ recommended)
- API credentials for OPNsense
- SSH access (optional, for advanced features)

### Quick Start with npm

1. Install the package:
```bash
npm install -g opnsense-mcp-server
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
opnsense-mcp-server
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
uniformly across all 140+ tools, not on a per-tool basis. If both are set,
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
git clone https://github.com/vespo92/OPNSenseMCP.git
cd OPNSenseMCP
bun install
```

3. Create your `.env` file (same as npm version above)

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
      "args": ["run", "/path/to/OPNSenseMCP/src/index.ts"],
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

## Usage with Claude Desktop (npm)

Add to your Claude Desktop configuration (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "opnsense": {
      "command": "npx",
      "args": ["opnsense-mcp-server"],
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
git clone https://github.com/vespo92/OPNSenseMCP.git
cd OPNSenseMCP
bun install
bun run build
bun run test
```

The lockfile is `bun.lock`; there is no `package-lock.json`. CI runs
`bun install --frozen-lockfile`, so commit `bun.lock` alongside any
`package.json` change.

### Project Structure
```
OPNSenseMCP/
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

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Support

- **Issues**: [GitHub Issues](https://github.com/vespo92/OPNSenseMCP/issues)
- **Discussions**: [GitHub Discussions](https://github.com/vespo92/OPNSenseMCP/discussions)
- **Documentation**: [Full Documentation](docs/)

## Acknowledgments

- Built for use with [Anthropic's Claude](https://claude.ai)
- Implements the [Model Context Protocol](https://modelcontextprotocol.io)
- Designed for [OPNsense](https://opnsense.org) firewall

---

**Version**: 0.8.2 | **Status**: Production Ready | **Last Updated**: August 2025
