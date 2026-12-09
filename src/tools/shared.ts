// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: none of its own: handlers that serve tools of several areas.
// Moved verbatim from src/index.ts (#29): definitions from ListTools, handlers
// from the CallTool switch, with `this` (the server) now `ctx`.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import type { ToolHandler } from './types.js';

// One handler for get_gateway_status, get_firmware_status,
// get_wireguard_status, list_firewall_rule_order (one switch case before).
export const statusHandler: ToolHandler = async (ctx, args, name) => {
  await ctx.ensureInitialized();
  try {
    const result =
      name === 'get_gateway_status' ? await ctx.statusResource!.gateways() :
      name === 'get_firmware_status' ? await ctx.statusResource!.firmware() :
      name === 'get_wireguard_status' ? await ctx.wireGuardResource!.overview() :
      await ctx.ruleOrderResource!.list({
        interface: args?.interface as string | undefined,
        unusedOnly: Boolean(args?.unusedOnly),
        includeAutomatic: Boolean(args?.includeAutomatic),
      });
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  } catch (error: any) {
    throw new McpError(ErrorCode.InternalError, `${name} failed: ${error.message}`);
  }
};

// One handler for list_gateways, update_gateway, list_gateway_groups,
// create_gateway_group, update_gateway_group, delete_gateway_group,
// list_routes, delete_route, reload_interface, check_firmware_updates,
// update_firmware, get_firmware_update_progress, list_snapshots,
// create_snapshot, delete_snapshot, list_dnsbl_policies,
// update_dnsbl_allowlist, get_alias_contents, find_aliases_for_ip (one switch
// case before).
export const resourceToolsHandler: ToolHandler = async (ctx, args, name) => {
  await ctx.ensureInitialized();
  const a: any = args ?? {};
  const gw = ctx.gatewayResource!, fw = ctx.firmwareResource!, dns = ctx.dnsblAllowlistResource!;
  const req = (k: string) => { if (a[k] === undefined || a[k] === '') throw new McpError(ErrorCode.InvalidRequest, `${k} is required`); return a[k]; };
  const group = { name: a.name, tiers: a.tiers, trigger: a.trigger, poolOptions: a.poolOptions, description: a.description };
  const handlers: Record<string, () => Promise<unknown>> = {
    list_gateways: () => gw.list(),
    update_gateway: () => gw.update(req('gateway'), a),
    list_gateway_groups: () => gw.listGroups(),
    create_gateway_group: () => gw.createGroup(group),
    update_gateway_group: () => gw.updateGroup(req('group'), group),
    delete_gateway_group: () => gw.deleteGroup(req('group')),
    list_routes: () => gw.routes({ family: a.family, interface: a.interface, destination: a.destination }),
    delete_route: () => gw.deleteRoute(req('destination'), req('gateway'), a.family),
    reload_interface: () => ctx.statusResource!.reloadInterface(req('interface')),
    check_firmware_updates: () => fw.check(),
    update_firmware: () => fw.update(),
    get_firmware_update_progress: () => fw.progress(a.lines),
    list_snapshots: () => fw.listSnapshots(),
    create_snapshot: () => fw.createSnapshot(a.name, a.note),
    delete_snapshot: () => fw.deleteSnapshot(req('snapshot')),
    list_dnsbl_policies: () => dns.listPolicies(),
    update_dnsbl_allowlist: () => dns.update(a),
    get_alias_contents: () => ctx.firewallAliasResource!.liveContents(req('alias'), a.limit),
    find_aliases_for_ip: () => ctx.firewallAliasResource!.aliasesContaining(req('ip')),
  };
  try {
    const result: any = await handlers[name]();
    const text = result && typeof result === 'object' && result.dryRun === true
      ? ctx.writeDone(`${name} ${JSON.stringify(result.detail ?? a)}`)
      : JSON.stringify(result, null, 2);
    return { content: [{ type: 'text', text }] };
  } catch (error: any) {
    if (error instanceof McpError) throw error;
    throw new McpError(ErrorCode.InternalError, `${name} failed: ${error.message}`);
  }
};

