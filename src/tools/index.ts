// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Every tool the server offers: its definition (name, description, input
 * schema, as ListTools returns it) and its handler. Each area's tools live in
 * src/tools/<area>.ts; what a tool changes is declared in ./writes.ts and the
 * release or plugin it needs in src/utils/opnsense-version.ts.
 */
import { serverTools } from './server.js';
import { vlansTools } from './vlans.js';
import { firewallRulesTools } from './firewall-rules.js';
import { firewallLogTools } from './firewall-log.js';
import { firewallAliasesTools } from './firewall-aliases.js';
import { backupsTools } from './backups.js';
import { interfacesTools } from './interfaces.js';
import { dhcpTools } from './dhcp.js';
import { diagnosticsTools } from './diagnostics.js';
import { firmwareTools } from './firmware.js';
import { packetCaptureTools } from './packet-capture.js';
import { routingTools } from './routing.js';
import { dnsTools } from './dns.js';
import { devicesTools } from './devices.js';
import { haproxyTools } from './haproxy.js';
import { monitTools } from './monit.js';
import { acmeTools } from './acme.js';
import { macroTools } from './macro.js';
import { iacTools } from './iac.js';
import { sshTools } from './ssh.js';
import { natTools } from './nat.js';
import { FEATURES } from '../features/index.js';
import { registerFeatures } from '../features/registry.js';
import type { ToolEntry } from './types.js';

export type { ToolArgs, ToolContext, ToolEntry, ToolHandler } from './types.js';

/**
 * The order ListTools has always used. Clients show tools in this order, so
 * a new tool goes in here as well as in its area's module.
 */
export const TOOL_ORDER: readonly string[] = [
  'configure',
  'list_vlans',
  'get_vlan',
  'create_vlan',
  'delete_vlan',
  'update_vlan',
  'list_firewall_rules',
  'get_firewall_rule',
  'create_firewall_rule',
  'create_firewall_preset',
  'update_firewall_rule',
  'delete_firewall_rule',
  'toggle_firewall_rule',
  'toggle_firewall_rule_log',
  'get_firewall_log',
  'list_firewall_states',
  'find_firewall_rules',
  'list_firewall_aliases',
  'get_firewall_alias',
  'create_firewall_alias',
  'update_firewall_alias',
  'delete_firewall_alias',
  'create_backup',
  'list_backups',
  'restore_backup',
  'test_connection',
  'list_interface_groups',
  'get_interfaces',
  'list_kea_subnets',
  'list_kea_leases',
  'get_gateway_status',
  'get_firmware_status',
  'ping_host',
  'traceroute_host',
  'clear_firewall_states',
  'list_firewall_rule_order',
  'get_wireguard_status',
  'capture_packets',
  'start_packet_capture',
  'list_packet_captures',
  'get_packet_capture',
  'stop_packet_capture',
  'download_packet_capture',
  'delete_packet_capture',
  'list_gateways',
  'update_gateway',
  'list_gateway_groups',
  'create_gateway_group',
  'update_gateway_group',
  'delete_gateway_group',
  'list_routes',
  'delete_route',
  'reload_interface',
  'check_firmware_updates',
  'update_firmware',
  'get_firmware_update_progress',
  'list_snapshots',
  'create_snapshot',
  'delete_snapshot',
  'list_dnsbl_policies',
  'update_dnsbl_allowlist',
  'get_alias_contents',
  'find_aliases_for_ip',
  'list_kea_reservations',
  'create_kea_reservation',
  'delete_kea_reservation',
  'list_dhcp_leases',
  'find_device_by_name',
  'find_device_by_mac',
  'get_devices_by_interface',
  'list_arp_entries',
  'find_arp_by_ip',
  'find_arp_by_mac',
  'find_arp_by_interface',
  'find_arp_by_hostname',
  'get_arp_stats',
  'find_devices_on_vlan',
  'list_dns_blocklist',
  'block_domain',
  'unblock_domain',
  'block_multiple_domains',
  'apply_blocklist_category',
  'search_dns_blocklist',
  'toggle_blocklist_entry',
  'list_available_dnsbl',
  'add_dnsbl_subscription',
  'remove_dnsbl_subscription',
  'update_dnsbl_subscription',
  'haproxy_service_control',
  'monit_status',
  'monit_get_settings',
  'monit_add_service',
  'monit_update_service',
  'monit_delete_service',
  'monit_add_test',
  'monit_update_test',
  'monit_delete_test',
  'monit_add_alert',
  'monit_update_alert',
  'monit_delete_alert',
  'acme_get_settings',
  'acme_update_certificate',
  'acme_renew_certificate',
  'acme_sign_certificate',
  'acme_revoke_certificate',
  'acme_add_action',
  'acme_delete_action',
  'interface_list_overview',
  'interface_get_config',
  'interface_update_config',
  'haproxy_backend_create',
  'haproxy_backend_list',
  'haproxy_backend_delete',
  'haproxy_frontend_create',
  'haproxy_frontend_list',
  'haproxy_frontend_delete',
  'haproxy_certificate_list',
  'haproxy_certificate_create',
  'haproxy_acl_create',
  'haproxy_action_create',
  'haproxy_stats',
  'haproxy_backend_health',
  'haproxy_backend_update',
  'haproxy_backend_get',
  'haproxy_frontend_update',
  'haproxy_frontend_get',
  'haproxy_server_add',
  'haproxy_server_update',
  'haproxy_server_delete',
  'haproxy_acl_update',
  'haproxy_acl_delete',
  'haproxy_action_update',
  'haproxy_action_delete',
  'macro_start_recording',
  'macro_stop_recording',
  'macro_list',
  'macro_play',
  'macro_delete',
  'macro_analyze',
  'macro_generate_tool',
  'iac_plan_deployment',
  'iac_apply_deployment',
  'iac_destroy_deployment',
  'iac_list_resource_types',
  'ssh_execute',
  'ssh_reload_firewall',
  'ssh_show_routing',
  'ssh_show_pf_rules',
  'ssh_backup_config',
  'ssh_restore_config',
  'ssh_system_status',
  'nat_list_outbound',
  'nat_list_one_to_one',
  'nat_list_npt',
  'nat_list_port_forwards',
  'nat_get_mode',
  'nat_set_mode',
  'nat_create_outbound_rule',
  'nat_delete_outbound_rule',
  'nat_create_port_forward',
  'nat_delete_port_forward',
  'nat_analyze_config',
  'nat_apply_changes',
  'ssh_test_vlan_connectivity',
  'ssh_batch_execute',
];

const byName = new Map<string, ToolEntry>();
for (const t of [
  ...serverTools,
  ...vlansTools,
  ...firewallRulesTools,
  ...firewallLogTools,
  ...firewallAliasesTools,
  ...backupsTools,
  ...interfacesTools,
  ...dhcpTools,
  ...diagnosticsTools,
  ...firmwareTools,
  ...packetCaptureTools,
  ...routingTools,
  ...dnsTools,
  ...devicesTools,
  ...haproxyTools,
  ...monitTools,
  ...acmeTools,
  ...macroTools,
  ...iacTools,
  ...sshTools,
  ...natTools,
  // Areas already moved to src/features (#154).
  ...registerFeatures(FEATURES),
]) {
  if (byName.has(t.definition.name)) throw new Error(`Tool ${t.definition.name} is defined twice`);
  byName.set(t.definition.name, t);
}
{
  const missing = TOOL_ORDER.filter(n => !byName.has(n));
  const unordered = [...byName.keys()].filter(n => !TOOL_ORDER.includes(n));
  if (missing.length || unordered.length) {
    throw new Error(`TOOL_ORDER and the tool modules disagree: not defined ${missing.join(', ') || '-'}; not in TOOL_ORDER ${unordered.join(', ') || '-'}`);
  }
}

/** Every tool, in ListTools order. */
export const TOOLS: readonly ToolEntry[] = TOOL_ORDER.map(n => byName.get(n)!);

/** Handler by tool name. */
export const TOOL_HANDLERS: ReadonlyMap<string, ToolEntry['handler']> = new Map(TOOLS.map(t => [t.definition.name, t.handler]));
