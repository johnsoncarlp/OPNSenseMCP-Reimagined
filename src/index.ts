#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// OPNsense MCP server: tool definitions and handlers, over stdio, SSE or Streamable HTTP.
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
  McpError,
  ErrorCode
} from '@modelcontextprotocol/sdk/types.js';
import { readFileSync } from 'node:fs';

// The version users see is package.json's, so a release cannot report a stale one.
const PACKAGE_VERSION: string = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8')
).version;
import { listPrompts, getPrompt } from './prompts/index.js';

import { installProcessHandlers } from './utils/process-handlers.js';
import { logger } from './utils/logger.js';
import { isProbeDeniedByPrivilege } from './utils/connection-probe.js';
import {
  OpnsenseVersion,
  PluginState,
  PLUGIN_PROBES,
  parseOpnsenseVersion,
  filterTools,
  toolBlocker,
  pluginsToProbe
} from './utils/opnsense-version.js';

// Errors nothing else caught: exit on an uncaught exception, log rejections.
installProcessHandlers();

// Environment variables are provided by Claude Desktop/Code
// No need for dotenv - configuration comes from MCP client

// Import transport management
import { TransportManager } from './transports/TransportManager.js';
import { SSETransportServer } from './transports/SSETransportServer.js';
import { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';

// Import our API client and resources
import { OPNSenseAPIClient } from './api/client.js';
import { VlanResource } from './resources/vlan.js';
import { FirewallRuleResource } from './resources/firewall/rule.js';
import { NATResource } from './resources/firewall/nat.js';
import { BackupManager } from './resources/backup/manager.js';
import { DhcpLeaseResource } from './resources/services/dhcp/leases.js';
import { DnsBlocklistResource } from './resources/services/dns/blocklist.js';
import { HAProxyResource } from './resources/services/haproxy/index.js';
import { FirewallAliasResource } from './resources/firewall/alias.js';
import { MacroRecorder } from './macro/index.js';
import { ArpTableResource } from './resources/network/arp.js';
import { FirewallLogResource } from './resources/diagnostics/firewall-log.js';
import InterfaceConfigResource from './resources/network/interfaces.js';
import SSHExecutor, { sshConfigured } from './resources/ssh/executor.js';
import { MonitResource } from './resources/services/monitoring/monit.js';
import { InterfaceGroupResource } from './resources/firewall/interface-group.js';
import { AcmeClientResource } from './resources/services/acme/client.js';
import { KeaDhcpResource } from './resources/services/dhcp/kea.js';
import { StatusResource } from './resources/diagnostics/status.js';
import { GatewayResource } from './resources/routing/gateways.js';
import { FirmwareResource } from './resources/system/firmware.js';
import { DnsblAllowlistResource } from './resources/services/dns/dnsbl-allowlist.js';
import { PacketCaptureResource } from './resources/diagnostics/packet-capture.js';
import { RuleOrderResource } from './resources/firewall/rule-order.js';
import { WireGuardResource } from './resources/services/vpn/wireguard.js';

// Import IaC components
import { resourceRegistry } from './resources/registry.js';
import { DeploymentPlanner } from './deployment/planner.js';
import { ExecutionEngine } from './execution/engine.js';
import { ResourceStateStore } from './state/store.js';

// Import IaC resource definitions to register them
import './resources/network/vlan-iac.js';
import './resources/firewall/rule-iac.js';
import { FIREWALL_WRITE_TOOLS } from './tools/writes.js';
import { ConfigSchema, getSafetyConfig } from './config.js';
import { TOOLS, TOOL_HANDLERS, type ToolContext } from './tools/index.js';
import { handleIaCTool } from './tools/iac.js';
import { FEATURES } from './features/index.js';
import { buildFeatureResources, type FeatureResources } from './features/registry.js';
import type { Feature } from './features/define.js';

/**
 * Tools that change the firewall, used to hide them from ListTools and
 * hard-block them in CallTool when OPNSENSE_READ_ONLY=true. Each tool declares
 * what it changes in src/tools/writes.ts.
 */
const WRITE_TOOL_NAMES = FIREWALL_WRITE_TOOLS;

class OPNSenseMCPServer implements ToolContext {
  private server: Server;
  // Members without `private` are what tool handlers use: ToolContext in
  // src/tools/types.ts.
  client: OPNSenseAPIClient | null = null;
  lastInitError: string | null = null;
  // The initialize() in progress, shared by concurrent first calls so they
  // do not each build a client, resources and SSH executor.
  private initInFlight: Promise<boolean> | null = null;
  // Connected firewall's version, used to hide/block tools whose API is newer
  // than the firewall. null = unknown, which gates nothing.
  private firmwareVersion: OpnsenseVersion | null = null;
  // Installed state of the plugins some tools need (see PLUGIN_PROBES).
  private pluginStates: Record<string, PluginState> = {};
  vlanResource: VlanResource | null = null;
  firewallRuleResource: FirewallRuleResource | null = null;
  natResource: NATResource | null = null;
  keaDhcpResource: KeaDhcpResource | null = null;
  statusResource: StatusResource | null = null;
  gatewayResource: GatewayResource | null = null;
  firmwareResource: FirmwareResource | null = null;
  dnsblAllowlistResource: DnsblAllowlistResource | null = null;
  packetCaptureResource: PacketCaptureResource | null = null;
  ruleOrderResource: RuleOrderResource | null = null;
  wireGuardResource: WireGuardResource | null = null;
  backupManager: BackupManager | null = null;
  dhcpResource: DhcpLeaseResource | null = null;
  dnsBlocklistResource: DnsBlocklistResource | null = null;
  interfaceGroupResource: InterfaceGroupResource | null = null;
  haproxyResource: HAProxyResource | null = null;
  firewallAliasResource: FirewallAliasResource | null = null;
  macroRecorder: MacroRecorder | null = null;
  arpResource: ArpTableResource | null = null;
  firewallLogResource: FirewallLogResource | null = null;
  interfaceConfigResource: InterfaceConfigResource | null = null;
  sshExecutor: SSHExecutor | null = null;
  monitResource: MonitResource | null = null;
  acmeResource: AcmeClientResource | null = null;

  // Resources of the features in src/features, built with the rest.
  private featureResources: FeatureResources | null = null;

  // IaC components
  planner: DeploymentPlanner | null = null;
  engine: ExecutionEngine | null = null;
  stateStore: ResourceStateStore | null = null;
  private iacEnabled: boolean;

  constructor() {
    this.iacEnabled = process.env.IAC_ENABLED !== 'false';

    this.server = this.createMcpServer();
  }

  /**
   * Creates a new MCP Server (Protocol) instance with handlers wired up.
   *
   * The SDK's Protocol.connect() only permits one transport per Server
   * instance (it throws "Already connected to a transport" otherwise), so
   * every independent connection - each HTTP/SSE session - needs its own
   * Server built via this factory. Handlers close over `this` (shared
   * resources: API client, resources, IaC state), not over any particular
   * Server instance, so tool behavior is identical across every instance
   * this factory produces.
   */
  private createMcpServer(): Server {
    const server = new Server(
      {
        name: 'opnsense-mcp-reimagined',
        version: PACKAGE_VERSION,
      },
      {
        capabilities: {
          prompts: {},
          resources: {},
          tools: {}
        }
      }
    );

    this.setupHandlers(server);
    return server;
  }

  formatHostUrl(host: string): string {
    // If host doesn't start with http:// or https://, add https://
    if (!host.startsWith('http://') && !host.startsWith('https://')) {
      return `https://${host}`;
    }
    return host;
  }

  private async initialize() {
    try {
      // Check if we have environment variables configured
      if (!process.env.OPNSENSE_HOST || !process.env.OPNSENSE_API_KEY || !process.env.OPNSENSE_API_SECRET) {
        logger.info('OPNsense environment variables not configured. Server will start but requires configure tool to be called.');
        return false;
      }

      // Validate configuration
      const config = {
        ...ConfigSchema.parse({
          host: this.formatHostUrl(process.env.OPNSENSE_HOST),
          apiKey: process.env.OPNSENSE_API_KEY,
          apiSecret: process.env.OPNSENSE_API_SECRET,
          verifySsl: process.env.OPNSENSE_VERIFY_SSL !== 'false',
          clientCertPath: process.env.OPNSENSE_CLIENT_CERT_PATH,
          clientKeyPath: process.env.OPNSENSE_CLIENT_KEY_PATH,
          clientCertPfxPath: process.env.OPNSENSE_CLIENT_CERT_PFX_PATH,
          clientCertPassphrase: process.env.OPNSENSE_CLIENT_CERT_PASSPHRASE,
          caPath: process.env.OPNSENSE_CA_PATH
        }),
        ...getSafetyConfig()
      };

      if (config.readOnly) {
        logger.warn('OPNsense MCP server starting in READ-ONLY mode (OPNSENSE_READ_ONLY=true) — all write tools are hidden and all mutating API calls will be rejected.');
      } else if (config.dryRun) {
        logger.warn('OPNsense MCP server starting in DRY-RUN mode (OPNSENSE_DRY_RUN=true) — mutating API calls will be simulated and logged, not sent to the router.');
      }

      // Create the client and prove it actually connects before adopting it as
      // this.client - otherwise a failed testConnection() still leaves behind
      // a "configured" client and every subsequent ensureInitialized() call
      // short-circuits past the real error.
      const client = new OPNSenseAPIClient(config);
      const connectionTest = await client.testConnection();
      const probeDenied = isProbeDeniedByPrivilege(connectionTest);
      if (!connectionTest.success && !probeDenied) {
        this.lastInitError = connectionTest.error || 'Unknown connection error';
        throw new Error(`Failed to connect to OPNsense: ${connectionTest.error}`);
      }
      this.client = client;
      this.lastInitError = null;
      await this.detectFirmwareVersion(client, connectionTest.version);

      if (probeDenied) {
        logger.warn(
          'Connectivity probe GET /core/firmware/info was denied (403). This API key ' +
          'lacks page-system-firmware-manualupdate, which is normal for a ' +
          'least-privilege key. Continuing to start - every tool is still ' +
          'registered, and any that the key cannot use will report its own ' +
          'permission error when called.'
        );
      } else {
        logger.info(`Connected to OPNsense ${connectionTest.version}`);
      }

      this.buildResources(client);

      return true;
    } catch (error) {
      this.lastInitError = error instanceof Error ? error.message : 'Unknown error';
      logger.error('Failed to initialize OPNsense MCP server:', this.lastInitError);
      return false;
    }
  }

  /**
   * Build every client-bound resource for `client`. The env start-up path and
   * the `configure` tool both call this, so no tool is left null or still
   * bound to a previously configured firewall.
   */
  buildResources(client: OPNSenseAPIClient): void {
    this.macroRecorder = new MacroRecorder(client, process.env.MACRO_STORAGE_PATH);
    client.setRecorder((call) => this.macroRecorder?.recordAPICall(call));

    this.vlanResource = new VlanResource(client);
    // SSH settings come from the OPNSENSE_SSH_* environment only and
    // `configure` does not change them, so one executor serves every client
    // and every resource that uses SSH (NAT before 26.1).
    // Only when SSH is configured (OPNSENSE_SSH_HOST plus a key or password).
    this.sshExecutor ??= sshConfigured() ? new SSHExecutor() : null;

    this.firewallRuleResource = new FirewallRuleResource(client);
    this.natResource = new NATResource(client, this.sshExecutor);
    this.keaDhcpResource = new KeaDhcpResource(client);
    this.statusResource = new StatusResource(client);
    this.gatewayResource = new GatewayResource(client);
    this.firmwareResource = new FirmwareResource(client);
    this.dnsblAllowlistResource = new DnsblAllowlistResource(client);
    this.packetCaptureResource = new PacketCaptureResource(client, async (n) => (await new InterfaceConfigResource(client).listAssignments()).find(r => r.identifier === n.toLowerCase())?.device ?? null);
    this.ruleOrderResource = new RuleOrderResource(client);
    this.wireGuardResource = new WireGuardResource(client);
    this.dhcpResource = new DhcpLeaseResource(client);
    this.dnsBlocklistResource = new DnsBlocklistResource(client);
    this.interfaceGroupResource = new InterfaceGroupResource(client);
    this.haproxyResource = new HAProxyResource(client);
    this.firewallAliasResource = new FirewallAliasResource(client);
    this.arpResource = new ArpTableResource(client);
    this.firewallLogResource = new FirewallLogResource(client);
    this.interfaceConfigResource = new InterfaceConfigResource(client);
    this.monitResource = new MonitResource(client);
    this.acmeResource = new AcmeClientResource(client);

    this.featureResources = buildFeatureResources(FEATURES, { client, ssh: this.sshExecutor, recorder: this.macroRecorder });

    this.backupManager = process.env.BACKUP_ENABLED !== 'false'
      ? new BackupManager(client, process.env.BACKUP_PATH)
      : null;

    if (this.iacEnabled) {
      this.stateStore = new ResourceStateStore();
      this.planner = new DeploymentPlanner();
      this.engine = new ExecutionEngine(client);
    }
  }

  resourcesOf<R>(feature: Feature): R {
    if (!this.featureResources?.has(feature)) throw new McpError(ErrorCode.InternalError, `${feature.name} is not initialized`);
    return this.featureResources.get(feature) as R;
  }

  async detectFirmwareVersion(client: OPNSenseAPIClient, known?: string): Promise<void> {
    this.firmwareVersion = parseOpnsenseVersion(await client.detectVersion(known));
    if (this.firmwareVersion) {
      logger.info(`OPNsense version ${this.firmwareVersion.raw}: tools needing a newer release are hidden`);
    } else {
      logger.warn('Could not determine the OPNsense version; version-gated tools stay available');
    }
    this.pluginStates = {};
    for (const plugin of pluginsToProbe(this.firmwareVersion)) {
      this.pluginStates[plugin] = await client.probeEndpoint(PLUGIN_PROBES[plugin]);
    }
    const absent = Object.entries(this.pluginStates).filter(([, s]) => s === 'absent').map(([p]) => p);
    if (absent.length) {
      logger.info(`Plugins not installed: ${absent.join(', ')}; their tools are hidden`);
    }
  }

  /** Confirmation text for a write; says plainly when dry-run mode sent nothing. */
  /**
   * In dry-run mode, make every write tool's answer say so up front,
   * whatever its handler printed ("Successfully toggled ...").
   */
  private markDryRun(name: string, result: any): any {
    if (!WRITE_TOOL_NAMES.has(name) || !this.client?.isDryRun?.()) return result;
    const first = result?.content?.[0];
    if (first?.type !== 'text' || String(first.text).startsWith('DRY RUN')) return result;
    return { ...result, content: [{ ...first, text: `DRY RUN: nothing was sent to the firewall.\n${first.text}` }, ...result.content.slice(1)] };
  }

  writeDone(message: string): string {
    return this.client?.isDryRun()
      ? `DRY RUN: nothing was sent to the firewall. Would have: ${message}`
      : `✅ ${message}`;
  }

  async ensureInitialized(): Promise<void> {
    if (!this.client) {
      // Try to initialize with environment variables. Single flight: calls
      // arriving while it runs wait for the same attempt. A failed attempt
      // is not cached, so a later call tries again.
      this.initInFlight ??= this.initialize().finally(() => { this.initInFlight = null; });
      const initialized = await this.initInFlight;
      if (!initialized) {
        throw new McpError(
          ErrorCode.InternalError,
          this.lastInitError
            ? `OPNsense client not initialized: ${this.lastInitError}`
            : 'OPNsense client not initialized. Use configure tool first.'
        );
      }
    }
  }

  private setupHandlers(server: Server) {
    // List available tools
    server.setRequestHandler(ListToolsRequestSchema, async () => {
      // Every tool, in the order they have always been listed; the IaC tools
      // only when IaC is enabled.
      const allTools = TOOLS
        .filter(t => this.iacEnabled || !t.definition.name.startsWith('iac_'))
        .map(t => t.definition);

      // In read-only mode, hide write-capable tools entirely so the model
      // never sees them as an option. This is defense-in-depth: the real
      // enforcement is in OPNSenseAPIClient/SSHExecutor (they reject/simulate
      // mutations regardless of which tool called them), but not exposing the
      // tool at all is a stronger guarantee than trusting every call site.
      const safeTools = getSafetyConfig().readOnly
        ? allTools.filter(t => !WRITE_TOOL_NAMES.has(t.name))
        : allTools;

      // Hide tools whose API the connected firewall's release doesn't have,
      // and the ssh_* tools when SSH is not configured.
      const tools = filterTools(safeTools, { version: this.firmwareVersion, plugins: this.pluginStates, ssh: sshConfigured() });

      return { tools };
    });

    // Prompts: general workflows (src/prompts)
    server.setRequestHandler(ListPromptsRequestSchema, async () => ({ prompts: listPrompts() }));
    server.setRequestHandler(GetPromptRequestSchema, async (request) => {
      try {
        const prompt = getPrompt(request.params.name, (request.params.arguments ?? {}) as Record<string, string>);
        if (!prompt) throw new McpError(ErrorCode.InvalidParams, `Unknown prompt: ${request.params.name}`);
        return prompt;
      } catch (error: any) {
        if (error instanceof McpError) throw error;
        throw new McpError(ErrorCode.InvalidParams, error.message);
      }
    });

    // List available resources
    server.setRequestHandler(ListResourcesRequestSchema, async () => ({
      resources: [
        {
          uri: 'opnsense://vlans',
          name: 'VLANs',
          description: 'List of all configured VLANs',
          mimeType: 'application/json'
        },
        {
          uri: 'opnsense://firewall/rules',
          name: 'Firewall Rules',
          description: 'List of all firewall rules',
          mimeType: 'application/json'
        },
        {
          uri: 'opnsense://interfaces',
          name: 'Network Interfaces',
          description: 'Available network interfaces',
          mimeType: 'application/json'
        },
        {
          uri: 'opnsense://status',
          name: 'Connection Status',
          description: 'OPNsense connection status',
          mimeType: 'application/json'
        },
        {
          uri: 'opnsense://dhcp/leases',
          name: 'DHCP Leases',
          description: 'Current DHCP leases',
          mimeType: 'application/json'
        },
        {
          uri: 'opnsense://dns/blocklist',
          name: 'DNS Blocklist',
          description: 'DNS blocklist entries',
          mimeType: 'application/json'
        },
        {
          uri: 'opnsense://haproxy/backends',
          name: 'HAProxy Backends',
          description: 'HAProxy backend configurations',
          mimeType: 'application/json'
        },
        {
          uri: 'opnsense://haproxy/frontends',
          name: 'HAProxy Frontends',
          description: 'HAProxy frontend configurations',
          mimeType: 'application/json'
        },
        {
          uri: 'opnsense://haproxy/stats',
          name: 'HAProxy Statistics',
          description: 'HAProxy statistics and health status',
          mimeType: 'application/json'
        },
        {
          uri: 'opnsense://macros',
          name: 'Recorded Macros',
          description: 'List of recorded API macros',
          mimeType: 'application/json'
        },
        {
          uri: 'opnsense://arp',
          name: 'ARP Table',
          description: 'ARP table entries showing IP to MAC mappings',
          mimeType: 'application/json'
        },
        
        // IaC Resources (only if enabled)
        ...(this.iacEnabled ? [
          {
            uri: 'opnsense://iac/resources',
            name: 'IaC Resource Types',
            description: 'Available infrastructure resource types',
            mimeType: 'application/json'
          },
          {
            uri: 'opnsense://iac/deployments',
            name: 'Deployments',
            description: 'Current infrastructure deployments',
            mimeType: 'application/json'
          },
          {
            uri: 'opnsense://iac/state',
            name: 'Resource State',
            description: 'Current state of managed resources',
            mimeType: 'application/json'
          }
        ] : [])
      ]
    }));

    // Read resource
    server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
      await this.ensureInitialized();

      const uri = request.params.uri;
      
      // Handle IaC resources
      if (uri.startsWith('opnsense://iac/')) {
        if (!this.iacEnabled) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'IaC features are disabled. Set IAC_ENABLED=true to enable.'
          );
        }
        return this.handleIaCResourceRead(uri);
      }

      switch (uri) {
        case 'opnsense://vlans': {
          const vlans = await this.vlanResource!.list();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(vlans, null, 2)
            }]
          };
        }

        case 'opnsense://firewall/rules': {
          const rules = await this.firewallRuleResource!.list();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(rules, null, 2)
            }]
          };
        }

        case 'opnsense://interfaces': {
          const interfaces = await this.vlanResource!.getAvailableInterfaces();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(interfaces, null, 2)
            }]
          };
        }

        case 'opnsense://status': {
          const status = await this.client!.testConnection();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(status, null, 2)
            }]
          };
        }

        case 'opnsense://dhcp/leases': {
          if (!this.dhcpResource) {
            throw new McpError(
              ErrorCode.InternalError,
              'DHCP resource not initialized'
            );
          }
          const leases = await this.dhcpResource!.listLeases();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(leases, null, 2)
            }]
          };
        }

        case 'opnsense://dns/blocklist': {
          if (!this.dnsBlocklistResource) {
            throw new McpError(
              ErrorCode.InternalError,
              'DNS blocklist resource not initialized'
            );
          }
          const blocklist = await this.dnsBlocklistResource!.list();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(blocklist, null, 2)
            }]
          };
        }

        case 'opnsense://haproxy/backends': {
          if (!this.haproxyResource) {
            throw new McpError(
              ErrorCode.InternalError,
              'HAProxy resource not initialized'
            );
          }
          const backends = await this.haproxyResource!.listBackends();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(backends, null, 2)
            }]
          };
        }

        case 'opnsense://haproxy/frontends': {
          if (!this.haproxyResource) {
            throw new McpError(
              ErrorCode.InternalError,
              'HAProxy resource not initialized'
            );
          }
          const frontends = await this.haproxyResource!.listFrontends();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(frontends, null, 2)
            }]
          };
        }

        case 'opnsense://haproxy/stats': {
          if (!this.haproxyResource) {
            throw new McpError(
              ErrorCode.InternalError,
              'HAProxy resource not initialized'
            );
          }
          const stats = await this.haproxyResource!.getStats();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(stats, null, 2)
            }]
          };
        }

        case 'opnsense://macros': {
          if (!this.macroRecorder) {
            throw new McpError(
              ErrorCode.InternalError,
              'Macro recorder not initialized'
            );
          }
          const macros = await this.macroRecorder!.listMacros();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(macros, null, 2)
            }]
          };
        }

        case 'opnsense://arp': {
          if (!this.arpResource) {
            throw new McpError(
              ErrorCode.InternalError,
              'ARP resource not initialized'
            );
          }
          const arpEntries = await this.arpResource!.list();
          return {
            contents: [{
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(arpEntries, null, 2)
            }]
          };
        }

        default:
          throw new McpError(
            ErrorCode.InvalidRequest,
            `Unknown resource: ${uri}`
          );
      }
    });

    // Handle tool calls
    server.setRequestHandler(CallToolRequestSchema, async (request) => this.markDryRun(request.params.name, await (async () => {
      const { name, arguments: args } = request.params;

      // Hard block, independent of ListTools filtering above — covers direct
      // calls to a write tool by name even if a client cached an older tool
      // list. The API client / SSH executor would reject the mutation anyway,
      // but failing here is faster and gives a clearer error.
      if (getSafetyConfig().readOnly && WRITE_TOOL_NAMES.has(name)) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          `Tool '${name}' is unavailable: server is running in read-only mode (OPNSENSE_READ_ONLY=true).`
        );
      }

      // Same check at call time, for clients holding a stale tool list.
      const versionBlocker = toolBlocker(name, { version: this.firmwareVersion, plugins: this.pluginStates, ssh: sshConfigured() });
      if (versionBlocker) {
        throw new McpError(ErrorCode.InvalidRequest, versionBlocker);
      }

      // IaC tools need IaC enabled
      if (name.startsWith('iac_') && !this.iacEnabled) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'IaC features are disabled. Set IAC_ENABLED=true to enable.'
        );
      }

      // Each tool's handler is in src/tools/<area>.ts; the server passes
      // itself as the handler's context (ToolContext, src/tools/types.ts).
      const handler = TOOL_HANDLERS.get(name);
      if (handler) {
        return handler(this, args, name);
      }
      // An unknown iac_* name gets the IaC dispatcher's own error.
      if (name.startsWith('iac_')) {
        return handleIaCTool(this, name, args);
      }
      throw new McpError(
        ErrorCode.MethodNotFound,
        `Unknown tool: ${name}`
      );
    })()));
  }

  async start() {
    try {
      // Try to initialize with environment variables
      await this.initialize();
    } catch (error) {
      logger.warn('Auto-initialization failed. Use configure tool to set up connection.');
    }

    // Get transport configuration
    const transportType = TransportManager.getTransportType();
    const transportOptions = TransportManager.getTransportOptions();

    // Create and connect transport
    const transportOrServer = await TransportManager.createTransport(transportType, transportOptions);
    
    if (transportType === 'stdio') {
      // For STDIO, connect directly
      await this.server.connect(transportOrServer as Transport);
      logger.info('OPNsense MCP server running on stdio');
    } else if (transportType === 'sse' || transportType === 'streamable-http') {
      // For SSE and Streamable HTTP, set up connection handler
      // Both use SSETransportServer which handles /sse (legacy) and /mcp (streamable HTTP)
      const sseServer = transportOrServer as SSETransportServer;
      sseServer.onConnection(async (transport) => {
        // Each SSE/Streamable HTTP client gets its own Server instance -
        // the SDK's Protocol only supports one transport per Server.
        // (stdio, above, keeps using the single `this.server` built in
        // the constructor - that path is unaffected.)
        const server = this.createMcpServer();
        await server.connect(transport);
        logger.info(`New ${transportType} client connected`);
      });
      const port = transportOptions.port || 3000;
      logger.info(`OPNsense MCP server running on ${transportType} (port: ${port})`);
      if (transportType === 'streamable-http') {
        logger.info(`Streamable HTTP endpoint: http://${transportOptions.host || '127.0.0.1'}:${port}/mcp`);
      }
      logger.info('Waiting for client connections...');
    }
  }
  
  // IaC Handler Methods
  private async handleIaCResourceRead(uri: string) {
    if (!this.iacEnabled) {
      throw new McpError(
        ErrorCode.InvalidRequest,
        'IaC features are disabled'
      );
    }

    switch (uri) {
      case 'opnsense://iac/resources': {
        const types = resourceRegistry.listResourceTypes();
        return {
          contents: [{
            uri,
            mimeType: 'application/json',
            text: JSON.stringify({
              types,
              definitions: resourceRegistry.exportDefinitions()
            }, null, 2)
          }]
        };
      }
      
      case 'opnsense://iac/deployments': {
        if (!this.stateStore) {
          throw new McpError(ErrorCode.InternalError, 'State store not initialized');
        }
        const deployments = await this.stateStore.listDeployments();
        return {
          contents: [{
            uri,
            mimeType: 'application/json',
            text: JSON.stringify(deployments, null, 2)
          }]
        };
      }
      
      case 'opnsense://iac/state': {
        if (!this.stateStore) {
          throw new McpError(ErrorCode.InternalError, 'State store not initialized');
        }
        const state = await this.stateStore.getCurrentState();
        return {
          contents: [{
            uri,
            mimeType: 'application/json',
            text: JSON.stringify(state, null, 2)
          }]
        };
      }
      
      default:
        throw new McpError(
          ErrorCode.InvalidRequest,
          `Unknown IaC resource: ${uri}`
        );
    }
  }
}

// Start the server
const server = new OPNSenseMCPServer();
server.start().catch(error => logger.error('Server startup failed:', error));
