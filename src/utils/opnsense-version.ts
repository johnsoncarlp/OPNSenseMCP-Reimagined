// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * OPNsense version parsing and per-tool minimum-version gating.
 *
 * Lives in its own module (not index.ts) so it can be unit tested: index.ts
 * starts the MCP server as a side effect of being imported.
 *
 * OPNsense versions look like `26.7`, `26.7.10`, `26.7.10p1`, `24.1.3_2`, or,
 * from diagnostics/system/system_information, `OPNsense 26.7.10p1-amd64`.
 * Releases are YY.1 (January) and YY.7 (July); gates only ever need
 * major.minor.patch, so the `pN` / `_N` hotfix suffixes are ignored.
 */

export interface OpnsenseVersion {
  major: number;
  minor: number;
  patch: number;
  raw: string;
}

export function parseOpnsenseVersion(input: string | undefined | null): OpnsenseVersion | null {
  if (!input) return null;
  const m = String(input).match(/(\d{2})\.(\d{1,2})(?:\.(\d+))?/);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: m[3] ? Number(m[3]) : 0,
    raw: String(input).trim(),
  };
}

/** Negative if a < b, 0 if equal, positive if a > b (major.minor.patch only). */
export function compareOpnsenseVersions(a: OpnsenseVersion, b: OpnsenseVersion): number {
  return a.major - b.major || a.minor - b.minor || a.patch - b.patch;
}

/**
 * Minimum OPNsense release each version-gated tool needs, i.e. the first
 * release whose core ships the API controller/action the tool calls (checked
 * against the opnsense/core release tags). Tools not listed are ungated.
 */
export const TOOL_MIN_VERSIONS: Readonly<Record<string, string>> = {
  get_firewall_log: '19.7',
  list_firewall_states: '21.7',
  list_firewall_aliases: '19.7',
  get_firewall_alias: '19.7',
  create_firewall_alias: '19.7',
  update_firewall_alias: '19.7',
  delete_firewall_alias: '19.7',
  list_interface_groups: '23.7',
  list_kea_subnets: '24.1',
  list_kea_reservations: '24.1',
  create_kea_reservation: '24.1',
  delete_kea_reservation: '24.1',
  // monit/* (core since before 19.7): first in core 19.7
  monit_add_alert: '19.7',
  monit_add_service: '19.7',
  monit_add_test: '19.7',
  monit_delete_alert: '19.7',
  monit_delete_service: '19.7',
  monit_delete_test: '19.7',
  monit_get_settings: '19.7',
  monit_status: '19.7',
  monit_update_alert: '19.7',
  monit_update_service: '19.7',
  monit_update_test: '19.7',
  // unbound/settings/get: first in core 21.7
  list_available_dnsbl: '21.7',
  list_dns_blocklist: '21.7',
  search_dns_blocklist: '21.7',
  // interfaces/vlan_settings: first in core 22.1.4
  list_vlans: '22.1.4',
  get_vlan: '22.1.4',
  create_vlan: '22.1.4',
  update_vlan: '22.1.4',
  delete_vlan: '22.1.4',
  get_interfaces: '22.1.4',
  // unbound/settings/*HostOverride: first in core 22.1.5
  block_domain: '22.1.5',
  block_multiple_domains: '22.1.5',
  unblock_domain: '22.1.5',
  apply_blocklist_category: '22.1.5',
  toggle_blocklist_entry: '22.1.5',
  // core/backup/backups, download, revert_backup: first in core 23.7.6
  create_backup: '23.7.6',
  list_backups: '23.7.6',
  restore_backup: '23.7.6',
  // firewall/filter in core (earlier: os-firewall plugin, see TOOL_PLUGINS): first in core 24.1
  list_firewall_rules: '24.1',
  get_firewall_rule: '24.1',
  find_firewall_rules: '24.1',
  create_firewall_rule: '24.1',
  create_firewall_preset: '24.1',
  update_firewall_rule: '24.1',
  delete_firewall_rule: '24.1',
  toggle_firewall_rule: '24.1',
  toggle_firewall_rule_log: '24.1',
  // trust/cert: first in core 24.7
  haproxy_certificate_list: '24.7',
  haproxy_certificate_create: '24.7',
  // unbound/settings/{add,set,del,get}Dnsbl: first in core 25.7.8
  add_dnsbl_subscription: '25.7.8',
  update_dnsbl_subscription: '25.7.8',
  remove_dnsbl_subscription: '25.7.8',
  // interfaces/assignment (per-interface settings such as blockpriv): first in core 26.7
  interface_get_config: '26.7',
  interface_update_config: '26.7',
  // firewall/one_to_one (24.1.9) and firewall/npt (24.1): API-only listings
  nat_list_one_to_one: '24.1.9',
  nat_list_npt: '24.1',
  // Status/diagnostics tools: first core release with every endpoint they call
  list_kea_leases: '24.1',
  get_gateway_status: '20.7.4',
  get_firmware_status: '19.7',
  ping_host: '23.1.6',
  traceroute_host: '23.1.7',
  clear_firewall_states: '21.7',
  list_firewall_rule_order: '24.1',
  get_wireguard_status: '24.1',
  capture_packets: '22.7.7',
  start_packet_capture: '22.7.7',
  list_packet_captures: '22.7.7',
  get_packet_capture: '22.7.7',
  stop_packet_capture: '22.7.7',
  download_packet_capture: '22.7.7',
  delete_packet_capture: '22.7.7',
  // Gateways, firmware, snapshots, routes, DNSBL allowlist, alias contents
  list_gateways: '24.1',
  update_gateway: '24.1',
  list_gateway_groups: '26.7',
  create_gateway_group: '26.7',
  update_gateway_group: '26.7',
  delete_gateway_group: '26.7',
  list_routes: '19.7',
  delete_route: '20.1',
  reload_interface: '24.1',
  check_firmware_updates: '21.1.3',
  update_firmware: '21.1.3',
  get_firmware_update_progress: '19.7',
  list_snapshots: '24.7.3',
  create_snapshot: '24.7.3',
  delete_snapshot: '24.7.3',
  list_dnsbl_policies: '25.7.8',
  update_dnsbl_allowlist: '25.7.8',
  get_alias_contents: '19.7',
  find_aliases_for_ip: '19.7',
};

// ---------------------------------------------------------------------------
// Supported releases (rolling)
//
// The four most recent community releases, about two years. When a new one
// ships (January: YY.1, July: YY.7), add it and drop the oldest; then run
// npm run docs:tools to regenerate the README matrix and docs/TOOLS.md.
// Business Edition releases (YY.4, YY.10) are built on the community release
// before them and gate the same way, because they sort between the two:
// BE 26.4 is based on 26.1, BE 26.10 on 26.7. They cannot be tested here.
// ---------------------------------------------------------------------------

export const SUPPORTED_RELEASES: readonly string[] = ['25.1', '25.7', '26.1', '26.7'];
export const SUPPORTED_BUSINESS_RELEASES: readonly string[] = ['25.4', '25.10', '26.4', '26.10'];
/** Releases the integration suite ran on (lab VMs and production); 26.1 has no nano image to test with. */
export const TESTED_RELEASES: readonly string[] = ['25.1', '25.7', '26.7'];

/**
 * Tools that change NAT kept in config.xml before the release given: on
 * older releases they work over SSH (OPNSENSE_SSH_*), not the API.
 */
export const TOOL_SSH_BEFORE: Readonly<Record<string, string>> = {
  nat_create_port_forward: '26.1',
  nat_delete_port_forward: '26.1',
  nat_set_mode: '26.1.11',
};

/**
 * Tools that use the API but need SSH for part of their job before the
 * release given: nat_delete_outbound_rule deletes Automation > Source NAT
 * rules through the API, rules made under Firewall > NAT > Outbound over SSH.
 */
export const TOOL_PARTLY_SSH_BEFORE: Readonly<Record<string, string>> = {
  nat_delete_outbound_rule: '26.1',
};

/**
 * Tools that read NAT kept in config.xml before the release given: on older
 * releases they read it through the config backup API (no SSH needed).
 */
export const TOOL_CONFIG_READ_BEFORE: Readonly<Record<string, string>> = {
  nat_list_port_forwards: '26.1',
  nat_list_outbound: '26.1',
  nat_get_mode: '26.1.11',
  nat_analyze_config: '26.1.11',
};

/** Tools that only ever work over SSH. */
export const isSshOnlyTool = (tool: string): boolean => tool.startsWith('ssh_');

/**
 * How `tool` works on community release `release` (e.g. "26.1", meaning any
 * 26.1.x), for the support matrix:
 *   'API'      the REST API
 *   'config'   reads config.xml through the config backup API (no SSH)
 *   'SSH'      needs SSH credentials
 *   'API+SSH'  the API, and SSH for part of the job (TOOL_PARTLY_SSH_BEFORE)
 *   'plugin'   needs the plugin named in TOOL_PLUGINS
 *   'X.Y.Z+'   only from that patch release of this series
 *   '-'        not available
 * Combined as "SSH < 26.1.11" when a patch release of the series changes it.
 */
export function toolSupport(tool: string, release: string): string {
  const rel = parseOpnsenseVersion(release)!;
  const series = (v: OpnsenseVersion) => rel.major === v.major && rel.minor === v.minor;
  if (isSshOnlyTool(tool)) return 'SSH';
  const minRaw = TOOL_MIN_VERSIONS[tool];
  const plugin = TOOL_PLUGINS[tool];
  if (minRaw) {
    const min = parseOpnsenseVersion(minRaw)!;
    if (compareOpnsenseVersions(min, { ...rel, patch: 0 }) > 0) {
      if (series(min)) return `${minRaw}+`;
      return plugin ? 'plugin' : '-';
    }
  } else if (plugin) {
    return 'plugin';
  }
  const fallback = (table: Readonly<Record<string, string>>, label: string): string | null => {
    const raw = table[tool];
    if (!raw) return null;
    const from = parseOpnsenseVersion(raw)!;
    if (compareOpnsenseVersions(from, { ...rel, patch: 0 }) <= 0) return null;
    return series(from) ? `${label} < ${raw}` : label;
  };
  return fallback(TOOL_SSH_BEFORE, 'SSH') ?? fallback(TOOL_PARTLY_SSH_BEFORE, 'API+SSH')
    ?? fallback(TOOL_CONFIG_READ_BEFORE, 'config') ?? 'API';
}

/**
 * Why `tool` cannot run on `version`, or null if it can.
 *
 * An unknown version (null) never blocks: the version probe needs privileges
 * a least-privilege API key may lack, and hiding tools on a guess would be
 * worse than letting the call surface its own "Endpoint not found".
 */
export function toolVersionBlocker(
  tool: string,
  version: OpnsenseVersion | null,
  minVersions: Readonly<Record<string, string>> = TOOL_MIN_VERSIONS
): string | null {
  const min = minVersions[tool];
  if (!min || !version) return null;
  const minParsed = parseOpnsenseVersion(min);
  if (!minParsed) return null;
  if (compareOpnsenseVersions(version, minParsed) >= 0) return null;
  return `Tool '${tool}' requires OPNsense ${min} or newer; this firewall runs ${version.raw}.`;
}

/** Drop tools the connected firewall is too old for. Unknown version keeps all. */
export function filterToolsByVersion<T extends { name: string }>(
  tools: T[],
  version: OpnsenseVersion | null,
  minVersions: Readonly<Record<string, string>> = TOOL_MIN_VERSIONS
): T[] {
  if (!version) return tools;
  return tools.filter(t => toolVersionBlocker(t.name, version, minVersions) === null);
}

// ---------------------------------------------------------------------------
// Plugins
//
// Some tools need an OPNsense plugin rather than (or as an alternative to) a
// core release. Whether a plugin is installed is learned by GETting one of
// its endpoints: 404 = not installed. Anything else that is not a success
// (403 for a least-privilege key, a timeout) is 'unknown', and unknown never
// hides a tool.
// ---------------------------------------------------------------------------

export type PluginState = 'installed' | 'absent' | 'unknown';

/** Plugin -> a cheap GET endpoint that exists whenever the plugin is installed. */
export const PLUGIN_PROBES: Readonly<Record<string, string>> = {
  'os-haproxy': '/haproxy/settings/get',
  'os-acme-client': '/acmeclient/settings/get',
  // Served the MVC filter API from 20.1.3 until it moved into core in 24.1.
  'os-firewall': '/firewall/filter/get',
  // WireGuard moved from the os-wireguard plugin into core in 24.1.
  'os-wireguard': '/wireguard/general/get',
};

/**
 * Tool -> plugin that provides its API. With a TOOL_MIN_VERSIONS entry as
 * well, either is enough: core at/above the minimum, or the plugin.
 */
export const TOOL_PLUGINS: Readonly<Record<string, string>> = {
  haproxy_acl_create: 'os-haproxy',
  haproxy_acl_delete: 'os-haproxy',
  haproxy_acl_update: 'os-haproxy',
  haproxy_action_create: 'os-haproxy',
  haproxy_action_delete: 'os-haproxy',
  haproxy_action_update: 'os-haproxy',
  haproxy_backend_create: 'os-haproxy',
  haproxy_backend_delete: 'os-haproxy',
  haproxy_backend_get: 'os-haproxy',
  haproxy_backend_health: 'os-haproxy',
  haproxy_backend_list: 'os-haproxy',
  haproxy_backend_update: 'os-haproxy',
  haproxy_frontend_create: 'os-haproxy',
  haproxy_frontend_delete: 'os-haproxy',
  haproxy_frontend_get: 'os-haproxy',
  haproxy_frontend_list: 'os-haproxy',
  haproxy_frontend_update: 'os-haproxy',
  haproxy_server_add: 'os-haproxy',
  haproxy_server_delete: 'os-haproxy',
  haproxy_server_update: 'os-haproxy',
  haproxy_service_control: 'os-haproxy',
  haproxy_stats: 'os-haproxy',
  acme_add_action: 'os-acme-client',
  acme_delete_action: 'os-acme-client',
  acme_get_settings: 'os-acme-client',
  acme_renew_certificate: 'os-acme-client',
  acme_revoke_certificate: 'os-acme-client',
  acme_sign_certificate: 'os-acme-client',
  acme_update_certificate: 'os-acme-client',
  list_firewall_rules: 'os-firewall',
  get_firewall_rule: 'os-firewall',
  find_firewall_rules: 'os-firewall',
  create_firewall_rule: 'os-firewall',
  create_firewall_preset: 'os-firewall',
  update_firewall_rule: 'os-firewall',
  delete_firewall_rule: 'os-firewall',
  toggle_firewall_rule: 'os-firewall',
  toggle_firewall_rule_log: 'os-firewall',
  list_firewall_rule_order: 'os-firewall',
  get_wireguard_status: 'os-wireguard',
};

export interface GateContext {
  version: OpnsenseVersion | null;
  plugins: Readonly<Record<string, PluginState>>;
  /** false: SSH is not configured, so the ssh_* tools are unavailable. Omitted: not checked. */
  ssh?: boolean;
}

export interface GateTables {
  minVersions: Readonly<Record<string, string>>;
  plugins: Readonly<Record<string, string>>;
}

const DEFAULT_TABLES: GateTables = { minVersions: TOOL_MIN_VERSIONS, plugins: TOOL_PLUGINS };

/** Why `tool` is unavailable on this firewall, or null if it may run. */
export function toolBlocker(tool: string, ctx: GateContext, tables: GateTables = DEFAULT_TABLES): string | null {
  if (ctx.ssh === false && isSshOnlyTool(tool)) {
    return `Tool '${tool}' needs SSH: set OPNSENSE_SSH_HOST and OPNSENSE_SSH_KEY_PATH (or OPNSENSE_SSH_PASSWORD).`;
  }
  const plugin = tables.plugins[tool];
  const versionReason = toolVersionBlocker(tool, ctx.version, tables.minVersions);
  if (!plugin) return versionReason;
  const state = ctx.plugins[plugin] ?? 'unknown';
  if (state !== 'absent') return null;                       // installed or unknown
  if (tables.minVersions[tool]) {
    if (!versionReason) return null;                         // core is new enough
    return `Tool '${tool}' requires OPNsense ${tables.minVersions[tool]} or newer, or the ${plugin} plugin; ` +
      `this firewall runs ${ctx.version!.raw} without it.`;
  }
  return `Tool '${tool}' requires the ${plugin} plugin, which is not installed on this firewall.`;
}

export function filterTools<T extends { name: string }>(tools: T[], ctx: GateContext, tables: GateTables = DEFAULT_TABLES): T[] {
  return tools.filter(t => toolBlocker(t.name, ctx, tables) === null);
}

/**
 * Plugins whose state can change a decision: those required outright, and
 * those offered as the alternative to a core release this firewall is older
 * than. Everything else need not be probed.
 */
export function pluginsToProbe(version: OpnsenseVersion | null, tables: GateTables = DEFAULT_TABLES): string[] {
  const out = new Set<string>();
  for (const [tool, plugin] of Object.entries(tables.plugins)) {
    if (!tables.minVersions[tool] || toolVersionBlocker(tool, version, tables.minVersions)) out.add(plugin);
  }
  return [...out].sort();
}
