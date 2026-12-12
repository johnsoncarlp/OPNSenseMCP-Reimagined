// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// What a tool module (src/tools/<area>.ts) exports, and what its handlers may
// use of the server.
import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import type { OPNSenseAPIClient } from '../api/client.js';
import type { VlanResource } from '../resources/vlan.js';
import type { FirewallRuleResource } from '../resources/firewall/rule.js';
import type { NATResource } from '../resources/firewall/nat.js';
import type { BackupManager } from '../resources/backup/manager.js';
import type { DhcpLeaseResource } from '../resources/services/dhcp/leases.js';
import type { DnsBlocklistResource } from '../resources/services/dns/blocklist.js';
import type { HAProxyResource } from '../resources/services/haproxy/index.js';
import type { FirewallAliasResource } from '../resources/firewall/alias.js';
import type { MacroRecorder } from '../macro/index.js';
import type { ArpTableResource } from '../resources/network/arp.js';
import type { FirewallLogResource } from '../resources/diagnostics/firewall-log.js';
import type InterfaceConfigResource from '../resources/network/interfaces.js';
import type SSHExecutor from '../resources/ssh/executor.js';
import type { MonitResource } from '../resources/services/monitoring/monit.js';
import type { InterfaceGroupResource } from '../resources/firewall/interface-group.js';
import type { AcmeClientResource } from '../resources/services/acme/client.js';
import type { KeaDhcpResource } from '../resources/services/dhcp/kea.js';
import type { StatusResource } from '../resources/diagnostics/status.js';
import type { GatewayResource } from '../resources/routing/gateways.js';
import type { FirmwareResource } from '../resources/system/firmware.js';
import type { DnsblAllowlistResource } from '../resources/services/dns/dnsbl-allowlist.js';
import type { PacketCaptureResource } from '../resources/diagnostics/packet-capture.js';
import type { RuleOrderResource } from '../resources/firewall/rule-order.js';
import type { WireGuardResource } from '../resources/services/vpn/wireguard.js';
import type { DeploymentPlanner } from '../deployment/planner.js';
import type { ExecutionEngine } from '../execution/engine.js';
import type { ResourceStateStore } from '../state/store.js';
import type { Feature } from '../features/define.js';

/** A tool call's arguments, as the MCP request carries them. */
export type ToolArgs = Record<string, unknown> | undefined;

/**
 * The part of the server a handler may use: the API client, the resources
 * built for it, and a few helpers. The server (src/index.ts) implements it and
 * passes itself. Resources are null until the server is configured; a handler
 * calls ensureInitialized() first.
 */
export interface ToolContext {
  // `configure` replaces the client.
  client: OPNSenseAPIClient | null;
  lastInitError: string | null;

  vlanResource: VlanResource | null;
  firewallRuleResource: FirewallRuleResource | null;
  natResource: NATResource | null;
  keaDhcpResource: KeaDhcpResource | null;
  statusResource: StatusResource | null;
  gatewayResource: GatewayResource | null;
  firmwareResource: FirmwareResource | null;
  dnsblAllowlistResource: DnsblAllowlistResource | null;
  packetCaptureResource: PacketCaptureResource | null;
  ruleOrderResource: RuleOrderResource | null;
  wireGuardResource: WireGuardResource | null;
  backupManager: BackupManager | null;
  dhcpResource: DhcpLeaseResource | null;
  dnsBlocklistResource: DnsBlocklistResource | null;
  interfaceGroupResource: InterfaceGroupResource | null;
  haproxyResource: HAProxyResource | null;
  firewallAliasResource: FirewallAliasResource | null;
  macroRecorder: MacroRecorder | null;
  arpResource: ArpTableResource | null;
  firewallLogResource: FirewallLogResource | null;
  interfaceConfigResource: InterfaceConfigResource | null;
  sshExecutor: SSHExecutor | null;
  monitResource: MonitResource | null;
  acmeResource: AcmeClientResource | null;

  planner: DeploymentPlanner | null;
  engine: ExecutionEngine | null;
  stateStore: ResourceStateStore | null;

  /** Connects with the environment's settings if not yet connected; throws if it cannot. */
  ensureInitialized(): Promise<void>;
  /** Confirmation text for a write; says plainly when dry-run mode sent nothing. */
  writeDone(message: string): string;
  formatHostUrl(host: string): string;
  detectFirmwareVersion(client: OPNSenseAPIClient, known?: string): Promise<void>;
  /** The resources `feature` built for the connected client. */
  resourcesOf<R>(feature: Feature): R;
  /** Builds every client-bound resource for `client`. */
  buildResources(client: OPNSenseAPIClient): void;
}

/** Runs one tool call. `name` is the tool called, for handlers shared by several tools. */
export type ToolHandler = (ctx: ToolContext, args: ToolArgs, name: string) => Promise<CallToolResult>;

/** A tool: what ListTools shows, and what runs when it is called. */
export interface ToolEntry {
  definition: Tool;
  handler: ToolHandler;
}
