# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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