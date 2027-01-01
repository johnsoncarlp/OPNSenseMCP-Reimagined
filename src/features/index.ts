// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson
// Copyright (c) 2026 Mathias Rangger

/**
 * Every feature, in the order ListTools and docs/TOOLS.md show them. A new
 * area adds its import and its line in FEATURES; everything else here is
 * derived from what the tools declare.
 */
import type { Feature, ToolWrites } from './define.js';
import { gateTables, mcpResources, pluginProbes, registerFeatures, toolWrites, type RegisteredTool } from './registry.js';
import type { GateTables } from '../utils/opnsense-version.js';
import server from './server.js';
import system from './system.js';
import firewallRules from './firewall-rules.js';
import firewallAliases from './firewall-aliases.js';
import firewallLog from './firewall-log.js';
import logs from './logs.js';
import nat from './nat.js';
import interfaces from './interfaces.js';
import vlans from './vlans.js';
import devices from './devices.js';
import dhcp from './dhcp.js';
import dns from './dns.js';
import routing from './routing.js';
import diagnostics from './diagnostics.js';
import vpn from './vpn.js';
import packetCapture from './packet-capture.js';
import firmware from './firmware.js';
import backups from './backups.js';
import monit from './monit.js';
import haproxy from './haproxy.js';
import acme from './acme.js';
import crowdsec from './crowdsec.js';
import ssh from './ssh.js';
import iac from './iac.js';
import macro from './macro.js';

export const FEATURES: readonly Feature[] = [
  server,
  system,
  firewallRules,
  firewallAliases,
  firewallLog,
  logs,
  nat,
  interfaces,
  vlans,
  devices,
  dhcp,
  dns,
  routing,
  diagnostics,
  vpn,
  packetCapture,
  firmware,
  backups,
  monit,
  haproxy,
  acme,
  crowdsec,
  ssh,
  iac,
  macro,
];

/** Every tool, in ListTools order. */
export const TOOLS: readonly RegisteredTool[] = registerFeatures(FEATURES);

/** Tool by name. */
export const TOOLS_BY_NAME: ReadonlyMap<string, RegisteredTool> = new Map(TOOLS.map(t => [t.definition.name, t]));

/** Every opnsense:// resource by URI, in ListResources order. */
export const MCP_RESOURCES = mcpResources(FEATURES);

/** What each tool changes. */
export const TOOL_WRITES: Readonly<Record<string, ToolWrites>> = toolWrites(TOOLS);

/** Tools that change the firewall: hidden in read-only mode, simulated in dry-run. */
export const FIREWALL_WRITE_TOOLS: ReadonlySet<string> = new Set(
  TOOLS.filter(t => t.writes === 'firewall').map(t => t.definition.name),
);

/** The release, plugin or SSH access each tool needs. */
export const TOOL_GATES: GateTables = gateTables(TOOLS);

/** Plugin -> a GET endpoint that exists whenever the plugin is installed. */
export const PLUGIN_PROBES: Readonly<Record<string, string>> = pluginProbes(FEATURES);
