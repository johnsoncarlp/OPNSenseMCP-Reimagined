#!/usr/bin/env node

// OPNsense MCP Server - Phase 3 Implementation with Dual Transport Support
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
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
import { z } from 'zod';
import { readFileSync } from 'node:fs';

// The version users see is package.json's, so a release cannot report a stale one.
const PACKAGE_VERSION: string = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8')
).version;
import { listPrompts, getPrompt } from './prompts/index.js';

import { flag } from './utils/flag.js';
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

// Register global error handlers to prevent process crashes from uncaught exceptions
// This is defense-in-depth for errors in async callbacks (e.g., ssh2 stream handlers)
process.on('uncaughtException', (error) => {
  logger.error('[FATAL] Uncaught Exception:', error instanceof Error ? {
    message: error.message,
    stack: error.stack,
    name: error.name
  } : error);
  // Do NOT call process.exit() - let the MCP server continue running
  // The error will be logged and handled gracefully
});

process.on('unhandledRejection', (reason, promise) => {
  logger.error('[FATAL] Unhandled Rejection:', {
    reason: reason instanceof Error ? {
      message: reason.message,
      stack: reason.stack,
      name: reason.name
    } : reason,
    promise
  });
  // Do NOT call process.exit() - let the MCP server continue running
});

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
import { MCPCacheManager } from './cache/manager.js';
import { DhcpLeaseResource } from './resources/services/dhcp/leases.js';
import { DnsBlocklistResource } from './resources/services/dns/blocklist.js';
import { HAProxyResource } from './resources/services/haproxy/index.js';
import { FirewallAliasResource } from './resources/firewall/alias.js';
import { MacroRecorder } from './macro/index.js';
import { ArpTableResource } from './resources/network/arp.js';
import { FirewallLogResource } from './resources/diagnostics/firewall-log.js';
import InterfaceConfigResource from './resources/network/interfaces.js';
import SSHExecutor from './resources/ssh/executor.js';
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

// Configuration schema
const ConfigSchema = z.object({
  host: z.string().url(),
  apiKey: z.string().min(1),
  apiSecret: z.string().min(1),
  verifySsl: z.boolean().default(true),
  clientCertPath: z.string().optional(),
  clientKeyPath: z.string().optional(),
  clientCertPfxPath: z.string().optional(),
  clientCertPassphrase: z.string().optional(),
  dryRun: z.boolean().default(false),
  readOnly: z.boolean().default(false)
});

/**
 * Safety mode is an operator-controlled setting, not something the model
 * can grant itself. It is always sourced from the environment and applied
 * *after* parsing any client-supplied `configure` args, so a tool call can
 * never widen access beyond what OPNSENSE_DRY_RUN / OPNSENSE_READ_ONLY allow.
 */
function getSafetyConfig(): { dryRun: boolean; readOnly: boolean } {
  return {
    dryRun: process.env.OPNSENSE_DRY_RUN === 'true',
    readOnly: process.env.OPNSENSE_READ_ONLY === 'true'
  };
}

/**
 * Tools that mutate router state (create/update/delete/toggle/apply/restore/
 * enable/fix-style operations), used to hide them from ListTools and hard-block
 * them in CallTool when OPNSENSE_READ_ONLY=true. Deliberately excludes
 * ssh_-prefixed tools: those are backed by SSHExecutor, which already gates
 * per-command (see READ_ONLY_COMMAND_PATTERNS in
 * src/resources/ssh/executor.ts) so read-only diagnostics like
 * ssh_show_pf_rules keep working under OPNSENSE_READ_ONLY instead of being
 * blanket-blocked along with genuinely destructive commands in the same tool.
 * `configure` is also excluded — it only sets up the API connection and is
 * needed to reach a working state in the first place.
 */
const WRITE_TOOL_NAMES = new Set<string>([
  'create_vlan', 'update_vlan', 'delete_vlan',
  'create_firewall_rule', 'create_firewall_preset', 'update_firewall_rule',
  'delete_firewall_rule', 'toggle_firewall_rule', 'toggle_firewall_rule_log',
  'restore_backup',
  'create_firewall_alias', 'update_firewall_alias', 'delete_firewall_alias',
  'block_domain', 'unblock_domain', 'block_multiple_domains',
  'apply_blocklist_category', 'toggle_blocklist_entry',
  'add_dnsbl_subscription', 'remove_dnsbl_subscription', 'update_dnsbl_subscription',
  'haproxy_service_control',
  'create_kea_reservation', 'delete_kea_reservation',
  'monit_add_service', 'monit_update_service', 'monit_delete_service',
  'monit_add_test', 'monit_update_test', 'monit_delete_test',
  'monit_add_alert', 'monit_update_alert', 'monit_delete_alert',
  'acme_update_certificate', 'acme_renew_certificate', 'acme_sign_certificate',
  'acme_revoke_certificate', 'acme_add_action', 'acme_delete_action',
  'interface_update_config',
  'haproxy_backend_create', 'haproxy_backend_delete', 'haproxy_backend_update',
  'haproxy_frontend_create', 'haproxy_frontend_delete', 'haproxy_frontend_update',
  'haproxy_certificate_create',
  'haproxy_acl_create', 'haproxy_acl_update', 'haproxy_acl_delete',
  'haproxy_action_create', 'haproxy_action_update', 'haproxy_action_delete',
  'haproxy_server_add', 'haproxy_server_update', 'haproxy_server_delete',
  'macro_play',
  'iac_apply_deployment', 'iac_destroy_deployment',
  'nat_set_mode', 'nat_create_outbound_rule', 'nat_delete_outbound_rule',
  'nat_create_port_forward', 'nat_delete_port_forward',
  'nat_apply_changes',
  'clear_firewall_states',
  'ssh_restore_config',
  'create_gateway_group',
  'create_snapshot',
  'delete_gateway_group',
  'delete_route',
  'delete_snapshot',
  'reload_interface',
  'update_dnsbl_allowlist',
  'update_firmware',
  'update_gateway',
  'update_gateway_group'
]);

class OPNSenseMCPServer {
  private server: Server;
  private client: OPNSenseAPIClient | null = null;
  private lastInitError: string | null = null;
  // Connected firewall's version, used to hide/block tools whose API is newer
  // than the firewall. null = unknown, which gates nothing.
  private firmwareVersion: OpnsenseVersion | null = null;
  // Installed state of the plugins some tools need (see PLUGIN_PROBES).
  private pluginStates: Record<string, PluginState> = {};
  private vlanResource: VlanResource | null = null;
  private firewallRuleResource: FirewallRuleResource | null = null;
  private natResource: NATResource | null = null;
  private keaDhcpResource: KeaDhcpResource | null = null;
  private statusResource: StatusResource | null = null;
  private gatewayResource: GatewayResource | null = null;
  private firmwareResource: FirmwareResource | null = null;
  private dnsblAllowlistResource: DnsblAllowlistResource | null = null;
  private packetCaptureResource: PacketCaptureResource | null = null;
  private ruleOrderResource: RuleOrderResource | null = null;
  private wireGuardResource: WireGuardResource | null = null;
  private backupManager: BackupManager | null = null;
  private cacheManager: MCPCacheManager | null = null;
  private dhcpResource: DhcpLeaseResource | null = null;
  private dnsBlocklistResource: DnsBlocklistResource | null = null;
  private interfaceGroupResource: InterfaceGroupResource | null = null;
  private haproxyResource: HAProxyResource | null = null;
  private firewallAliasResource: FirewallAliasResource | null = null;
  private macroRecorder: MacroRecorder | null = null;
  private arpResource: ArpTableResource | null = null;
  private firewallLogResource: FirewallLogResource | null = null;
  private interfaceConfigResource: InterfaceConfigResource | null = null;
  private sshExecutor: SSHExecutor | null = null;
  private monitResource: MonitResource | null = null;
  private acmeResource: AcmeClientResource | null = null;

  // IaC components
  private planner: DeploymentPlanner | null = null;
  private engine: ExecutionEngine | null = null;
  private stateStore: ResourceStateStore | null = null;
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

  private formatHostUrl(host: string): string {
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
          clientCertPassphrase: process.env.OPNSENSE_CLIENT_CERT_PASSPHRASE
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

      // Initialize macro recorder
      this.macroRecorder = new MacroRecorder(this.client, process.env.MACRO_STORAGE_PATH);

      // Set up recording in the API client
      this.client.setRecorder((call) => this.macroRecorder?.recordAPICall(call));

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

      // Initialize resources
      this.vlanResource = new VlanResource(this.client);
      this.firewallRuleResource = new FirewallRuleResource(this.client);
      this.natResource = new NATResource(this.client);
      this.keaDhcpResource = new KeaDhcpResource(this.client);
      this.statusResource = new StatusResource(this.client);
      this.gatewayResource = new GatewayResource(this.client);
      this.firmwareResource = new FirmwareResource(this.client);
      this.dnsblAllowlistResource = new DnsblAllowlistResource(this.client);
      this.packetCaptureResource = new PacketCaptureResource(this.client, async (n) => (await new InterfaceConfigResource(this.client!).listAssignments()).find(r => r.identifier === n.toLowerCase())?.device ?? null);
      this.ruleOrderResource = new RuleOrderResource(this.client);
      this.wireGuardResource = new WireGuardResource(this.client);
      this.dhcpResource = new DhcpLeaseResource(this.client);
      this.dnsBlocklistResource = new DnsBlocklistResource(this.client);
      this.interfaceGroupResource = new InterfaceGroupResource(this.client);
      this.haproxyResource = new HAProxyResource(this.client);
      this.firewallAliasResource = new FirewallAliasResource(this.client);
      this.arpResource = new ArpTableResource(this.client);
      this.firewallLogResource = new FirewallLogResource(this.client);
      this.interfaceConfigResource = new InterfaceConfigResource(this.client);
      this.monitResource = new MonitResource(this.client);
      this.acmeResource = new AcmeClientResource(this.client);

      // Initialize SSH executor for direct CLI access
      this.sshExecutor = new SSHExecutor();
      
      // Initialize backup manager
      if (process.env.BACKUP_ENABLED !== 'false') {
        this.backupManager = new BackupManager(this.client, process.env.BACKUP_PATH);
      }
      
      // Initialize cache manager (optional)
      if (process.env.ENABLE_CACHE === 'true') {
        try {
          this.cacheManager = new MCPCacheManager(this.client, {
            redisHost: process.env.REDIS_HOST,
            redisPort: parseInt(process.env.REDIS_PORT || '6379'),
            postgresHost: process.env.POSTGRES_HOST,
            postgresPort: parseInt(process.env.POSTGRES_PORT || '5432'),
            postgresDb: process.env.POSTGRES_DB,
            postgresUser: process.env.POSTGRES_USER,
            postgresPassword: process.env.POSTGRES_PASSWORD,
            cacheTTL: parseInt(process.env.CACHE_TTL || '300'),
            enableCache: true
          });
          logger.info('Cache manager initialized');
        } catch (error) {
          logger.warn('Cache manager disabled:', error instanceof Error ? error.message : 'Unknown error');
        }
      }
      
      // Initialize IaC components if enabled
      if (this.iacEnabled) {
        logger.info('Initializing IaC components...');
        this.stateStore = new ResourceStateStore();
        this.planner = new DeploymentPlanner();
        this.engine = new ExecutionEngine(this.client);
        logger.info('IaC components initialized');
      }

      return true;
    } catch (error) {
      this.lastInitError = error instanceof Error ? error.message : 'Unknown error';
      logger.error('Failed to initialize OPNsense MCP server:', this.lastInitError);
      return false;
    }
  }

  private async detectFirmwareVersion(client: OPNSenseAPIClient, known?: string): Promise<void> {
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

  private writeDone(message: string): string {
    return this.client?.isDryRun()
      ? `DRY RUN: nothing was sent to the firewall. Would have: ${message}`
      : `✅ ${message}`;
  }

  private async ensureInitialized(): Promise<void> {
    if (!this.client) {
      // Try to initialize with environment variables
      const initialized = await this.initialize();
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
    const allTools = [
        // Configuration tool
        {
          name: 'configure',
          description: 'Configure OPNsense connection',
          inputSchema: {
            type: 'object',
            properties: {
              host: { type: 'string', description: 'OPNsense hostname or IP' },
              apiKey: { type: 'string', description: 'API key' },
              apiSecret: { type: 'string', description: 'API secret' },
              verifySsl: { type: 'boolean', description: 'Verify SSL certificate', default: true }
            },
            required: ['host', 'apiKey', 'apiSecret']
          }
        },

        // VLAN Management Tools
        {
          name: 'list_vlans',
          description: 'List all VLANs',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'get_vlan',
          description: 'Get VLAN details',
          inputSchema: {
            type: 'object',
            properties: {
              tag: { type: 'string', description: 'VLAN tag number' }
            },
            required: ['tag']
          }
        },
        {
          name: 'create_vlan',
          description: 'Create a new VLAN',
          inputSchema: {
            type: 'object',
            properties: {
              interface: { type: 'string', description: 'Physical interface (e.g., igc3)' },
              tag: { type: 'string', description: 'VLAN tag (1-4094)' },
              description: { type: 'string', description: 'VLAN description' },
              pcp: { type: 'string', description: 'Priority Code Point (0-7)', default: '0' }
            },
            required: ['interface', 'tag']
          }
        },
        {
          name: 'delete_vlan',
          description: 'Delete a VLAN',
          inputSchema: {
            type: 'object',
            properties: {
              tag: { type: 'string', description: 'VLAN tag to delete' }
            },
            required: ['tag']
          }
        },
        {
          name: 'update_vlan',
          description: 'Update VLAN description',
          inputSchema: {
            type: 'object',
            properties: {
              tag: { type: 'string', description: 'VLAN tag' },
              description: { type: 'string', description: 'New description' }
            },
            required: ['tag', 'description']
          }
        },

        // Firewall Rule Management Tools
        {
          name: 'list_firewall_rules',
          description: 'List all firewall rules',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'get_firewall_rule',
          description: 'Get firewall rule details',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Firewall rule UUID' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'create_firewall_rule',
          description: 'Create a new firewall rule',
          inputSchema: {
            type: 'object',
            properties: {
              action: { type: 'string', description: 'Rule action (pass/block/reject)', enum: ['pass', 'block', 'reject'] },
              interface: { type: 'string', description: 'Interface name' },
              direction: { type: 'string', description: 'Traffic direction', enum: ['in', 'out'] },
              protocol: { type: 'string', description: 'Protocol (any/tcp/udp/icmp)' },
              source: { type: 'string', description: 'Source address/network or "any"' },
              sourcePort: { type: 'string', description: 'Source port (for TCP/UDP)' },
              sourceNot: { type: 'boolean', description: 'Invert the source match: match anything that is NOT `source`', default: false },
              destination: { type: 'string', description: 'Destination address/network or "any"' },
              destinationNot: { type: 'boolean', description: 'Invert the destination match: match anything that is NOT `destination`. E.g. destination=<alias of all local networks> + destinationNot=true means "to the Internet"', default: false },
              destinationPort: { type: 'string', description: 'Destination port (for TCP/UDP)' },
              description: { type: 'string', description: 'Rule description' },
              enabled: { type: 'boolean', description: 'Enable rule', default: true }
            },
            required: ['action', 'interface', 'direction', 'protocol', 'source', 'destination']
          }
        },
        {
          name: 'create_firewall_preset',
          description: 'Create a firewall rule from a preset',
          inputSchema: {
            type: 'object',
            properties: {
              preset: { 
                type: 'string', 
                description: 'Preset name', 
                enum: ['allow-web', 'allow-ssh', 'block-all'] 
              },
              interface: { type: 'string', description: 'Interface name' },
              source: { type: 'string', description: 'Source override (optional)' },
              destination: { type: 'string', description: 'Destination override (optional)' },
              description: { type: 'string', description: 'Description override (optional)' }
            },
            required: ['preset', 'interface']
          }
        },
        {
          name: 'update_firewall_rule',
          description: 'Update a firewall rule',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Firewall rule UUID' },
              enabled: { type: 'boolean', description: 'Enable/disable rule' },
              description: { type: 'string', description: 'New description' },
              source: { type: 'string', description: 'New source' },
              destination: { type: 'string', description: 'New destination' },
              sourceNot: { type: 'boolean', description: 'Invert the source match (NOT source)' },
              destinationNot: { type: 'boolean', description: 'Invert the destination match (NOT destination)' },
              sourcePort: { type: 'string', description: 'New source port' },
              destinationPort: { type: 'string', description: 'New destination port' },
              log: { type: 'boolean', description: 'Enable/disable logging for packets matching this rule' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'delete_firewall_rule',
          description: 'Delete a firewall rule',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Firewall rule UUID' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'toggle_firewall_rule',
          description: 'Toggle firewall rule enabled/disabled',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Firewall rule UUID' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'toggle_firewall_rule_log',
          description: 'Toggle logging on/off for a firewall rule, or set it explicitly with the "enable" argument',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Firewall rule UUID' },
              enable: { type: 'boolean', description: 'Optional: set logging explicitly (true=on, false=off). If omitted, the current state is flipped.' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'get_firewall_log',
          description: 'Read the live firewall (filter) log, newest first, to see what was passed or blocked and by which rule. ' +
            'The log is a small ring buffer (often only minutes on a busy firewall). Filters are applied after reading `limit` lines.',
          inputSchema: {
            type: 'object',
            properties: {
              limit: { type: 'number', description: 'Log lines to scan, newest first (default 500, max 5000)' },
              action: { type: 'string', enum: ['pass', 'block', 'reject'], description: 'Only this action' },
              interface: { type: 'string', description: 'Interface device (vlan0.200) or description (IoT), case-insensitive' },
              host: { type: 'string', description: 'IP that is either source or destination' },
              src: { type: 'string', description: 'Exact source IP' },
              dst: { type: 'string', description: 'Exact destination IP' },
              port: { type: 'string', description: 'Source or destination port' },
              rule: { type: 'string', description: 'Substring of the matching rule description, e.g. "Default deny"' }
            }
          }
        },
        {
          name: 'list_firewall_states',
          description: 'List live pf states (active connections) tracked by the firewall, optionally filtered by text or by the rule that created them',
          inputSchema: {
            type: 'object',
            properties: {
              search: { type: 'string', description: 'Free-text filter: address, port or protocol' },
              ruleId: { type: 'string', description: 'Only states created by this rule (its uuid)' },
              limit: { type: 'number', description: 'Max rows (default 100)' }
            }
          }
        },
        {
          name: 'find_firewall_rules',
          description: 'Find firewall rules by description',
          inputSchema: {
            type: 'object',
            properties: {
              description: { type: 'string', description: 'Description to search for' }
            },
            required: ['description']
          }
        },

        // Backup Management Tools
        {
          name: 'list_firewall_aliases',
          description: 'List firewall aliases (name, type, entries, description, entries loaded in pf)',
          inputSchema: {
            type: 'object',
            properties: {
              search: { type: 'string', description: 'Filter by text in name, description or content' }
            }
          }
        },
        {
          name: 'get_firewall_alias',
          description: 'Get one firewall alias by name or uuid',
          inputSchema: {
            type: 'object',
            properties: {
              alias: { type: 'string', description: 'Alias name or uuid' }
            },
            required: ['alias']
          }
        },
        {
          name: 'create_firewall_alias',
          description: 'Create a firewall alias and apply it',
          inputSchema: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Alias name (letters, digits, underscore)' },
              type: { type: 'string', description: 'host, network, port, url, urltable, geoip, networkgroup, mac, asn, dynipv6host, ...' },
              content: { type: 'array', items: { type: 'string' }, description: 'Entries: IPs, networks, ports, hostnames, URLs or other alias names, depending on type' },
              description: { type: 'string', description: 'Alias description' },
              enabled: { type: 'boolean', description: 'Enable alias', default: true }
            },
            required: ['name', 'type', 'content']
          }
        },
        {
          name: 'update_firewall_alias',
          description: 'Change a firewall alias (entries, description, enabled) and apply it. Only the given fields are changed.',
          inputSchema: {
            type: 'object',
            properties: {
              alias: { type: 'string', description: 'Alias name or uuid' },
              content: { type: 'array', items: { type: 'string' }, description: 'Replace all entries with these' },
              addEntries: { type: 'array', items: { type: 'string' }, description: 'Entries to add (kept if already present)' },
              removeEntries: { type: 'array', items: { type: 'string' }, description: 'Entries to remove' },
              description: { type: 'string', description: 'New description' },
              enabled: { type: 'boolean', description: 'Enable/disable alias' }
            },
            required: ['alias']
          }
        },
        {
          name: 'delete_firewall_alias',
          description: 'Delete a firewall alias and apply. OPNsense refuses if a rule or another alias still uses it.',
          inputSchema: {
            type: 'object',
            properties: {
              alias: { type: 'string', description: 'Alias name or uuid' }
            },
            required: ['alias']
          }
        },
        {
          name: 'create_backup',
          description: 'Download the current OPNsense config.xml and keep a copy on this machine (BACKUP_PATH, default ~/.opnsense-mcp/backups). The file contains secrets.',
          inputSchema: {
            type: 'object',
            properties: {
              description: { type: 'string', description: 'Backup description' }
            }
          }
        },
        {
          name: 'list_backups',
          description: 'List the firewall config history (one revision per config change; restorable with restore_backup) and the local copies made by create_backup',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'restore_backup',
          description: 'Revert the firewall configuration to a config history revision from list_backups. Rewrites config.xml only: services keep running with their current settings until reconfigured or the firewall reboots. Local copies cannot be restored over the API.',
          inputSchema: {
            type: 'object',
            properties: {
              backupId: { type: 'string', description: 'Config history id from list_backups, e.g. config-1796493216.16.xml' }
            },
            required: ['backupId']
          }
        },

        // Utility tools
        {
          name: 'test_connection',
          description: 'Test API connection and authentication',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'list_interface_groups',
          description: 'List firewall interface groups and their member interfaces. A rule on one group is evaluated after floating rules and before rules on a member interface.',
          inputSchema: {
            type: 'object',
            properties: {
              search: { type: 'string', description: 'Filter by group name or description' }
            }
          }
        },
        {
          name: 'get_interfaces',
          description: 'List available network interfaces',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },

        // DHCP Lease Management Tools
        {
          name: 'list_kea_subnets',
          description: 'List Kea DHCPv4 subnets (uuid, CIDR, pools, router, DNS)',
          inputSchema: {
            type: 'object',
            properties: {
              search: { type: 'string', description: 'Filter by text' }
            }
          }
        },
        {
          name: 'list_kea_leases',
          description: 'List current DHCPv4 leases from Kea: address, MAC, hostname, interface, expiry, whether reserved',
          inputSchema: {
            type: 'object',
            properties: {
              search: { type: 'string', description: 'Match address, MAC or hostname' },
              interface: { type: 'string', description: 'Only leases on this interface (identifier such as opt3, or its description)' }
            }
          }
        },
        {
          name: 'get_gateway_status',
          description: 'Status of every gateway as dpinger sees it: online/offline, packet loss, latency, monitor address',
          inputSchema: { type: 'object', properties: {} }
        },
        {
          name: 'get_firmware_status',
          description: 'Installed OPNsense version and the updates found by the last update check (does not start a new check)',
          inputSchema: { type: 'object', properties: {} }
        },
        {
          name: 'ping_host',
          description: 'Ping a host from the firewall for a few seconds and return sent/received/loss and round-trip times. Changes nothing on the firewall.',
          inputSchema: {
            type: 'object',
            properties: {
              host: { type: 'string', description: 'Hostname or address' },
              seconds: { type: 'number', description: 'How long to ping, 1-30 (default 4, one packet per second)' },
              family: { type: 'string', enum: ['ip', 'ip6'], description: 'IPv4 (ip, default) or IPv6 (ip6)' },
              sourceAddress: { type: 'string', description: 'Send from this firewall address, e.g. an interface address to test from that VLAN' }
            },
            required: ['host']
          }
        },
        {
          name: 'traceroute_host',
          description: 'Traceroute from the firewall to a host. Changes nothing on the firewall; can take up to a minute.',
          inputSchema: {
            type: 'object',
            properties: {
              host: { type: 'string', description: 'Hostname or address' },
              ipproto: { type: 'string', enum: ['inet', 'inet6'], description: 'IPv4 (default) or IPv6' },
              protocol: { type: 'string', enum: ['icmp', 'udp'], description: 'Probe protocol (default icmp)' },
              sourceAddress: { type: 'string', description: 'Send from this firewall address' }
            },
            required: ['host']
          }
        },
        {
          name: 'clear_firewall_states',
          description: 'Drop existing firewall states (connections) matching an address/network or created by one rule, so they are re-evaluated against the current rules. Needs a filter or ruleId; never drops everything.',
          inputSchema: {
            type: 'object',
            properties: {
              filter: { type: 'string', description: 'Address or network whose states to drop' },
              ruleId: { type: 'string', description: 'pf rule id (as get_firewall_log reports it) whose states to drop' }
            }
          }
        },
        {
          name: 'list_firewall_rule_order',
          description: 'Filter rules in the order OPNsense evaluates them, with tier (automatic, floating, group, interface), sequence and pf packet counters. The tier outranks the sequence number, so a rule on an interface group beats a rule on a member interface. Use unusedOnly to find enabled rules with no hits since the ruleset was last loaded.',
          inputSchema: {
            type: 'object',
            properties: {
              interface: { type: 'string', description: 'Only rules that can apply to this interface (its own, floating and group rules)' },
              unusedOnly: { type: 'boolean', description: 'Only enabled rules with 0 packets' },
              includeAutomatic: { type: 'boolean', description: 'Include automatic/system rules (default false)' }
            }
          }
        },
        {
          name: 'get_wireguard_status',
          description: 'WireGuard instances, peers and live handshake status (private keys are never returned)',
          inputSchema: { type: 'object', properties: {} }
        },
        {
          name: 'capture_packets',
          description: 'Capture packets on one or more interfaces for a few seconds (or until a packet count), then return them decoded (tcpdump -n -e) and delete the capture. For quick troubleshooting: is traffic arriving, from which MAC, is anything answering. Changes nothing in the firewall configuration.',
          inputSchema: {
            type: 'object',
            properties: {
              interfaces: { type: 'array', items: { type: 'string' }, description: 'Interfaces to capture on: identifiers (lan, opt3) or names (IoT)' },
              host: { type: 'string', description: 'Host filter, tcpdump style: "192.0.2.5", "net 192.0.2.0/24", "192.0.2.5 and not 192.0.2.6"' },
              port: { type: 'number', description: 'Only this port' },
              portNot: { type: 'boolean', description: 'Everything except this port' },
              protocol: { type: 'string', description: 'any (default), TCP, UDP, ICMP, IPV6-ICMP, ...' },
              protocolNot: { type: 'boolean', description: 'Everything except this protocol' },
              family: { type: 'string', enum: ['any', 'ip', 'ip6', 'arp'], description: 'Address family (default any)' },
              seconds: { type: 'number', description: 'Capture time, 1-120 (default 10)' },
              count: { type: 'number', description: 'Stop after this many packets (default 200)' },
              detail: { type: 'string', enum: ['normal', 'medium', 'high'], description: 'Decode detail (default normal)' },
              promiscuous: { type: 'boolean', description: 'Promiscuous mode (default off)' },
              keep: { type: 'boolean', description: 'Keep the capture on the firewall to download it afterwards' }
            },
            required: ['interfaces']
          }
        },
        {
          name: 'start_packet_capture',
          description: 'Start a packet capture that keeps running in the background (e.g. while waiting for an intermittent problem). Returns a job id for get_packet_capture, stop_packet_capture, download_packet_capture and delete_packet_capture.',
          inputSchema: {
            type: 'object',
            properties: {
              interfaces: { type: 'array', items: { type: 'string' }, description: 'Interfaces to capture on: identifiers (lan, opt3) or names (IoT)' },
              host: { type: 'string', description: 'Host filter, tcpdump style' },
              port: { type: 'number', description: 'Only this port' },
              portNot: { type: 'boolean', description: 'Everything except this port' },
              protocol: { type: 'string', description: 'any (default), TCP, UDP, ICMP, IPV6-ICMP, ...' },
              protocolNot: { type: 'boolean', description: 'Everything except this protocol' },
              family: { type: 'string', enum: ['any', 'ip', 'ip6', 'arp'], description: 'Address family (default any)' },
              count: { type: 'number', description: 'Stop after this many packets; 0 runs until stopped (default 100)' },
              snaplen: { type: 'number', description: 'Bytes captured per packet' },
              promiscuous: { type: 'boolean', description: 'Promiscuous mode (default off)' },
              description: { type: 'string', description: 'Label for the job' }
            },
            required: ['interfaces']
          }
        },
        {
          name: 'list_packet_captures',
          description: 'List packet capture jobs on the firewall and whether each is running',
          inputSchema: { type: 'object', properties: {} }
        },
        {
          name: 'get_packet_capture',
          description: 'Decoded packets of a capture job (running or stopped)',
          inputSchema: {
            type: 'object',
            properties: {
              jobId: { type: 'string', description: 'Job id from start_packet_capture or list_packet_captures' },
              detail: { type: 'string', enum: ['normal', 'medium', 'high'], description: 'Decode detail (default normal)' },
              limit: { type: 'number', description: 'Most packets per interface (default 200; the firewall returns at most ~500)' }
            },
            required: ['jobId']
          }
        },
        {
          name: 'stop_packet_capture',
          description: 'Stop a running packet capture; the captured packets stay available',
          inputSchema: { type: 'object', properties: { jobId: { type: 'string', description: 'Job id' } }, required: ['jobId'] }
        },
        {
          name: 'download_packet_capture',
          description: 'Save a capture as a zip of .pcap files (one per interface) on the machine running this server, for Wireshark. Stop the capture first: a running capture can download empty.',
          inputSchema: {
            type: 'object',
            properties: {
              jobId: { type: 'string', description: 'Job id' },
              path: { type: 'string', description: 'Where to save the zip (default: the system temp directory)' }
            },
            required: ['jobId']
          }
        },
        {
          name: 'delete_packet_capture',
          description: 'Stop a packet capture if running and delete it from the firewall',
          inputSchema: { type: 'object', properties: { jobId: { type: 'string', description: 'Job id' } }, required: ['jobId'] }
        },
        {
          name: 'list_gateways',
          description: "Gateways with their configuration (address, monitor IP, priority, weight, default, disabled) and live status",
          inputSchema: {
            "type": "object",
            "properties": {}
          }
        },
        {
          name: 'update_gateway',
          description: "Change a gateway's settings (disable/enable, monitor IP, priority, weight, thresholds) and apply. Changing the default gateway or disabling a WAN gateway can cut Internet access.",
          inputSchema: {
            "type": "object",
            "properties": {
              "gateway": {
                "type": "string",
                "description": "Gateway name or uuid"
              },
              "disabled": {
                "type": "boolean",
                "description": "Disable (true) or enable (false) the gateway"
              },
              "monitor": {
                "type": "string",
                "description": "Monitor IP dpinger pings ('' = the gateway itself)"
              },
              "monitorDisable": {
                "type": "boolean",
                "description": "Turn gateway monitoring off"
              },
              "priority": {
                "type": "number",
                "description": "Priority, lower wins (1-255)"
              },
              "weight": {
                "type": "number",
                "description": "Weight in a load-balancing group (1-5)"
              },
              "forceDown": {
                "type": "boolean",
                "description": "Mark the gateway down regardless of monitoring"
              },
              "defaultGateway": {
                "type": "boolean",
                "description": "Use as default gateway"
              },
              "description": {
                "type": "string",
                "description": "Description"
              },
              "latencyLow": {
                "type": "number",
                "description": "Latency warning threshold, ms"
              },
              "latencyHigh": {
                "type": "number",
                "description": "Latency down threshold, ms"
              },
              "lossLow": {
                "type": "number",
                "description": "Loss warning threshold, %"
              },
              "lossHigh": {
                "type": "number",
                "description": "Loss down threshold, %"
              }
            },
            "required": [
              "gateway"
            ]
          }
        },
        {
          name: 'list_gateway_groups',
          description: "Gateway groups (failover/load balancing) with their tiers and trigger",
          inputSchema: {
            "type": "object",
            "properties": {}
          }
        },
        {
          name: 'create_gateway_group',
          description: "Create a gateway group for failover or load balancing and apply",
          inputSchema: {
            "type": "object",
            "properties": {
              "name": {
                "type": "string",
                "description": "Group name"
              },
              "tiers": {
                "type": "array",
                "items": {
                  "type": "array",
                  "items": {
                    "type": "string"
                  }
                },
                "description": "Gateway names per tier: [[tier 1 ...], [tier 2 ...]] (up to 5). Same tier = load balance, later tier = failover."
              },
              "trigger": {
                "type": "string",
                "enum": [
                  "down",
                  "downloss",
                  "downlatency",
                  "downlosslatency"
                ],
                "description": "When a member counts as down (default down)"
              },
              "poolOptions": {
                "type": "string",
                "enum": [
                  "",
                  "round-robin",
                  "round-robin sticky-address"
                ],
                "description": "Load-balancing pool option"
              },
              "description": {
                "type": "string",
                "description": "Description"
              }
            },
            "required": [
              "name",
              "tiers"
            ]
          }
        },
        {
          name: 'update_gateway_group',
          description: "Change a gateway group (tiers, trigger, pool options, description) and apply",
          inputSchema: {
            "type": "object",
            "properties": {
              "group": {
                "type": "string",
                "description": "Group name or uuid"
              },
              "name": {
                "type": "string",
                "description": "Group name"
              },
              "tiers": {
                "type": "array",
                "items": {
                  "type": "array",
                  "items": {
                    "type": "string"
                  }
                },
                "description": "Gateway names per tier: [[tier 1 ...], [tier 2 ...]] (up to 5). Same tier = load balance, later tier = failover."
              },
              "trigger": {
                "type": "string",
                "enum": [
                  "down",
                  "downloss",
                  "downlatency",
                  "downlosslatency"
                ],
                "description": "When a member counts as down (default down)"
              },
              "poolOptions": {
                "type": "string",
                "enum": [
                  "",
                  "round-robin",
                  "round-robin sticky-address"
                ],
                "description": "Load-balancing pool option"
              },
              "description": {
                "type": "string",
                "description": "Description"
              }
            },
            "required": [
              "group"
            ]
          }
        },
        {
          name: 'delete_gateway_group',
          description: "Delete a gateway group and apply. Rules that use it as gateway stop policy routing.",
          inputSchema: {
            "type": "object",
            "properties": {
              "group": {
                "type": "string",
                "description": "Group name or uuid"
              }
            },
            "required": [
              "group"
            ]
          }
        },
        {
          name: 'list_routes',
          description: "The firewall's routing table as the kernel has it (all routes, including dynamic and directly connected ones)",
          inputSchema: {
            "type": "object",
            "properties": {
              "family": {
                "type": "string",
                "enum": [
                  "ipv4",
                  "ipv6"
                ],
                "description": "Only IPv4 or IPv6"
              },
              "interface": {
                "type": "string",
                "description": "Only routes on this interface (name or device)"
              },
              "destination": {
                "type": "string",
                "description": "Only destinations containing this text"
              }
            }
          }
        },
        {
          name: 'delete_route',
          description: "Remove one route from the kernel routing table (not from the configuration; a static route comes back on the next reload). Use the exact destination and gateway from list_routes.",
          inputSchema: {
            "type": "object",
            "properties": {
              "destination": {
                "type": "string",
                "description": "Destination as list_routes shows it"
              },
              "gateway": {
                "type": "string",
                "description": "Gateway as list_routes shows it"
              },
              "family": {
                "type": "string",
                "enum": [
                  "ipv4",
                  "ipv6"
                ],
                "description": "Default ipv4"
              }
            },
            "required": [
              "destination",
              "gateway"
            ]
          }
        },
        {
          name: 'reload_interface',
          description: "Reconfigure one interface like Interfaces > Overview > Reload; a DHCP interface asks for a new lease. Connections through it drop briefly.",
          inputSchema: {
            "type": "object",
            "properties": {
              "interface": {
                "type": "string",
                "description": "Identifier (wan, opt1), name (PrimaryWAN) or device"
              }
            },
            "required": [
              "interface"
            ]
          }
        },
        {
          name: 'check_firmware_updates',
          description: "Refresh the update catalogue (runs in the background, about a minute); then read get_firmware_status or get_firmware_update_progress",
          inputSchema: {
            "type": "object",
            "properties": {}
          }
        },
        {
          name: 'update_firmware',
          description: "Install pending minor updates (not major upgrades). Services restart and the firewall may reboot: take a snapshot first (create_snapshot) and follow with get_firmware_update_progress.",
          inputSchema: {
            "type": "object",
            "properties": {}
          }
        },
        {
          name: 'get_firmware_update_progress',
          description: "Progress of the running or last update check/update: running, done, reboot or error, with the end of the log",
          inputSchema: {
            "type": "object",
            "properties": {
              "lines": {
                "type": "number",
                "description": "Log lines to return (default 30)"
              }
            }
          }
        },
        {
          name: 'list_snapshots',
          description: "ZFS boot-environment snapshots (name, created, size, which one is active)",
          inputSchema: {
            "type": "object",
            "properties": {}
          }
        },
        {
          name: 'create_snapshot',
          description: "Create a ZFS boot-environment snapshot, e.g. before an update, to boot back into if it goes wrong",
          inputSchema: {
            "type": "object",
            "properties": {
              "name": {
                "type": "string",
                "description": "Name (default mcp-<date>)"
              },
              "note": {
                "type": "string",
                "description": "Note"
              }
            }
          }
        },
        {
          name: 'delete_snapshot',
          description: "Delete a boot-environment snapshot (never the active one)",
          inputSchema: {
            "type": "object",
            "properties": {
              "snapshot": {
                "type": "string",
                "description": "Snapshot name or uuid"
              }
            },
            "required": [
              "snapshot"
            ]
          }
        },
        {
          name: 'list_dnsbl_policies',
          description: "Unbound DNS blocklist policies with their allowlist, blocklist and source networks",
          inputSchema: {
            "type": "object",
            "properties": {}
          }
        },
        {
          name: 'update_dnsbl_allowlist',
          description: "Add or remove allowlist entries on a DNS blocklist policy, then reload the blocklists (takes ~30 s). Domains cover the domain and its subdomains.",
          inputSchema: {
            "type": "object",
            "properties": {
              "policy": {
                "type": "string",
                "description": "Policy description or uuid (optional when there is only one)"
              },
              "addDomains": {
                "type": "array",
                "items": {
                  "type": "string"
                },
                "description": "Domains to allow, e.g. example.com"
              },
              "removeDomains": {
                "type": "array",
                "items": {
                  "type": "string"
                },
                "description": "Domains to stop allowing"
              },
              "addPatterns": {
                "type": "array",
                "items": {
                  "type": "string"
                },
                "description": "Raw regular expressions to add"
              },
              "removePatterns": {
                "type": "array",
                "items": {
                  "type": "string"
                },
                "description": "Raw regular expressions to remove"
              }
            }
          }
        },
        {
          name: 'get_alias_contents',
          description: "What an alias holds in the firewall right now: host names resolved to addresses, MAC aliases to every address seen, URL tables to their entries",
          inputSchema: {
            "type": "object",
            "properties": {
              "alias": {
                "type": "string",
                "description": "Alias name"
              },
              "limit": {
                "type": "number",
                "description": "Most entries to return (default 500)"
              }
            },
            "required": [
              "alias"
            ]
          }
        },
        {
          name: 'find_aliases_for_ip',
          description: "Every alias (and interface network) that contains an address right now: which rules could match this host",
          inputSchema: {
            "type": "object",
            "properties": {
              "ip": {
                "type": "string",
                "description": "IP address"
              }
            },
            "required": [
              "ip"
            ]
          }
        },
        {
          name: 'list_kea_reservations',
          description: 'List Kea DHCPv4 host reservations (static IP per MAC)',
          inputSchema: {
            type: 'object',
            properties: {
              search: { type: 'string', description: 'Filter by IP, MAC, hostname or description' },
              subnet: { type: 'string', description: 'Only this subnet (uuid or CIDR)' }
            }
          }
        },
        {
          name: 'create_kea_reservation',
          description: 'Reserve an IPv4 address for a MAC in Kea DHCPv4 and apply. The subnet is the one containing the IP unless given. Refuses an IP or MAC already reserved in that subnet.',
          inputSchema: {
            type: 'object',
            properties: {
              ip: { type: 'string', description: 'IPv4 address to reserve' },
              mac: { type: 'string', description: 'Client MAC address' },
              hostname: { type: 'string', description: 'Hostname handed to the client' },
              description: { type: 'string', description: 'Description' },
              subnet: { type: 'string', description: 'Subnet uuid or CIDR (default: the subnet containing ip)' }
            },
            required: ['ip', 'mac']
          }
        },
        {
          name: 'delete_kea_reservation',
          description: 'Delete a Kea DHCPv4 reservation by uuid, IP or MAC (must match exactly one) and apply',
          inputSchema: {
            type: 'object',
            properties: {
              reservation: { type: 'string', description: 'Reservation uuid, reserved IP or MAC' }
            },
            required: ['reservation']
          }
        },
        {
          name: 'list_dhcp_leases',
          description: 'List DHCPv4 leases from every DHCP server the firewall runs (ISC, Kea, dnsmasq), merged',
          inputSchema: {
            type: 'object',
            properties: {
              interface: { 
                type: 'string', 
                description: 'Filter by interface (optional)' 
              }
            }
          }
        },
        {
          name: 'find_device_by_name',
          description: 'Find devices by hostname pattern in the DHCP leases (ISC, Kea or dnsmasq)',
          inputSchema: {
            type: 'object',
            properties: {
              pattern: { 
                type: 'string', 
                description: 'Hostname pattern to search (case-insensitive)' 
              }
            },
            required: ['pattern']
          }
        },
        {
          name: 'find_device_by_mac',
          description: 'Find device by MAC address',
          inputSchema: {
            type: 'object',
            properties: {
              mac: { 
                type: 'string', 
                description: 'MAC address (with or without colons)' 
              }
            },
            required: ['mac']
          }
        },
        {
          name: 'get_devices_by_interface',
          description: 'Group DHCP-leased devices by network interface',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },

        // ARP Table Management Tools
        {
          name: 'list_arp_entries',
          description: 'List all ARP table entries',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'find_arp_by_ip',
          description: 'Find ARP entries by IP address or subnet',
          inputSchema: {
            type: 'object',
            properties: {
              ipPattern: {
                type: 'string',
                description: 'IP address, prefix, or subnet (e.g., "192.168.1", "192.168.1.0/24")'
              }
            },
            required: ['ipPattern']
          }
        },
        {
          name: 'find_arp_by_mac',
          description: 'Find ARP entries by MAC address',
          inputSchema: {
            type: 'object',
            properties: {
              macPattern: {
                type: 'string',
                description: 'MAC address or partial MAC (with or without colons)'
              }
            },
            required: ['macPattern']
          }
        },
        {
          name: 'find_arp_by_interface',
          description: 'Find ARP entries on specific interface',
          inputSchema: {
            type: 'object',
            properties: {
              interface: {
                type: 'string',
                description: 'Interface name (e.g., "igc3_vlan6", "lan")'
              }
            },
            required: ['interface']
          }
        },
        {
          name: 'find_arp_by_hostname',
          description: 'Find ARP entries by hostname pattern',
          inputSchema: {
            type: 'object',
            properties: {
              pattern: {
                type: 'string',
                description: 'Hostname pattern to search'
              }
            },
            required: ['pattern']
          }
        },
        {
          name: 'get_arp_stats',
          description: 'Get ARP table statistics',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'find_devices_on_vlan',
          description: 'Find devices on specific VLAN',
          inputSchema: {
            type: 'object',
            properties: {
              vlanTag: {
                type: 'string',
                description: 'VLAN tag number (e.g., "6" for DMZ)'
              }
            },
            required: ['vlanTag']
          }
        },

        // DNS Blocklist Management Tools
        {
          name: 'list_dns_blocklist',
          description: 'List all DNS blocklist entries',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'block_domain',
          description: 'Add a domain to the DNS blocklist',
          inputSchema: {
            type: 'object',
            properties: {
              domain: { 
                type: 'string', 
                description: 'Domain to block (e.g., pornhub.com)' 
              },
              description: {
                type: 'string',
                description: 'Optional description for the block'
              }
            },
            required: ['domain']
          }
        },
        {
          name: 'unblock_domain',
          description: 'Remove a domain from the DNS blocklist',
          inputSchema: {
            type: 'object',
            properties: {
              domain: { 
                type: 'string', 
                description: 'Domain to unblock' 
              }
            },
            required: ['domain']
          }
        },
        {
          name: 'block_multiple_domains',
          description: 'Block multiple domains at once',
          inputSchema: {
            type: 'object',
            properties: {
              domains: { 
                type: 'array',
                items: { type: 'string' },
                description: 'List of domains to block' 
              },
              description: {
                type: 'string',
                description: 'Optional description for the blocks'
              }
            },
            required: ['domains']
          }
        },
        {
          name: 'apply_blocklist_category',
          description: 'Apply a predefined category of domain blocks',
          inputSchema: {
            type: 'object',
            properties: {
              category: { 
                type: 'string',
                enum: ['adult', 'malware', 'ads', 'social'],
                description: 'Category of domains to block' 
              }
            },
            required: ['category']
          }
        },
        {
          name: 'search_dns_blocklist',
          description: 'Search DNS blocklist entries',
          inputSchema: {
            type: 'object',
            properties: {
              pattern: { 
                type: 'string', 
                description: 'Pattern to search for in domains or descriptions' 
              }
            },
            required: ['pattern']
          }
        },
        {
          name: 'toggle_blocklist_entry',
          description: 'Enable/disable a DNS blocklist entry',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { 
                type: 'string', 
                description: 'UUID of the blocklist entry' 
              }
            },
            required: ['uuid']
          }
        },

        // DNSBL Subscription Management Tools
        {
          name: 'list_available_dnsbl',
          description: 'List all available DNSBL subscription lists (e.g. OISD, Hagezi, Abuse.ch)',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'add_dnsbl_subscription',
          description: 'Add a DNSBL subscription list (e.g. OISD, Hagezi, Abuse.ch ThreatFox)',
          inputSchema: {
            type: 'object',
            properties: {
              list_key: {
                type: 'string',
                description: 'The list key to add (e.g. "atf", "oisd1", "hgz003"). Use list_available_dnsbl to see valid keys.'
              },
              target_uuid: {
                type: 'string',
                description: 'Optional UUID of existing DNSBL entry to add the list to. If omitted, creates a new entry.'
              }
            },
            required: ['list_key']
          }
        },
        {
          name: 'remove_dnsbl_subscription',
          description: 'Remove a DNSBL subscription list. Deletes the entry if no lists remain.',
          inputSchema: {
            type: 'object',
            properties: {
              list_key: {
                type: 'string',
                description: 'The list key to remove (e.g. "atf", "oisd1")'
              },
              target_uuid: {
                type: 'string',
                description: 'UUID of the DNSBL entry to remove the list from'
              }
            },
            required: ['list_key', 'target_uuid']
          }
        },
        {
          name: 'update_dnsbl_subscription',
          description: 'Update a DNSBL subscription entry (change lists, enable/disable, update description)',
          inputSchema: {
            type: 'object',
            properties: {
              target_uuid: {
                type: 'string',
                description: 'UUID of the DNSBL entry to update'
              },
              list_keys: {
                type: 'array',
                items: { type: 'string' },
                description: 'Replace all selected lists with these keys'
              },
              enabled: {
                type: 'boolean',
                description: 'Enable or disable the DNSBL entry'
              },
              description: {
                type: 'string',
                description: 'Update the description'
              }
            },
            required: ['target_uuid']
          }
        },

        // HAProxy Service Control
        {
          name: 'haproxy_service_control',
          description: 'Control HAProxy service (start, stop, restart, reload)',
          inputSchema: {
            type: 'object',
            properties: {
              action: {
                type: 'string',
                enum: ['start', 'stop', 'restart', 'reload', 'status'],
                description: 'Service action to perform'
              }
            },
            required: ['action']
          }
        },

        // Monit Monitoring Tools
        {
          name: 'monit_status',
          description: 'Get Monit live status — shows if Monit is running and the state of all monitored services',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'monit_get_settings',
          description: 'Get full Monit configuration (general settings, services, tests, alerts)',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'monit_add_service',
          description: 'Add a new Monit monitored service (process, host, custom script, filesystem, network, etc.)',
          inputSchema: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Service name' },
              type: {
                type: 'string',
                description: 'Service type',
                enum: ['process', 'file', 'fifo', 'filesystem', 'directory', 'host', 'system', 'custom', 'network']
              },
              enabled: { type: 'boolean', description: 'Enable the service (default: true)', default: true },
              description: { type: 'string', description: 'Service description' },
              address: { type: 'string', description: 'Remote host address (for host type)' },
              path: { type: 'string', description: 'Path to file, directory, or script' },
              tests: { type: 'array', items: { type: 'string' }, description: 'Test UUIDs to attach' },
              depends: { type: 'array', items: { type: 'string' }, description: 'Service UUIDs this depends on' }
            },
            required: ['name', 'type']
          }
        },
        {
          name: 'monit_update_service',
          description: 'Update an existing Monit service',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the service to update' },
              enabled: { type: 'boolean', description: 'Enable or disable the service' },
              description: { type: 'string', description: 'Updated description' },
              address: { type: 'string', description: 'Updated address' },
              path: { type: 'string', description: 'Updated path' },
              tests: { type: 'array', items: { type: 'string' }, description: 'Replace test UUIDs' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'monit_delete_service',
          description: 'Delete a Monit monitored service',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the service to delete' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'monit_add_test',
          description: 'Add a new Monit test condition (CPU, memory, disk, custom, etc.)',
          inputSchema: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Test name' },
              type: {
                type: 'string',
                description: 'Test type (e.g. SystemResource, SpaceUsage, ProgramStatus, NetworkPing, Connection, Custom, etc.)'
              },
              condition: { type: 'string', description: 'Monit condition expression (e.g. "cpu usage is greater than 75%")' },
              action: {
                type: 'string',
                description: 'Action on failure',
                enum: ['alert', 'restart', 'start', 'stop', 'exec', 'unmonitor'],
                default: 'alert'
              },
              path: { type: 'string', description: 'Path for exec action' }
            },
            required: ['name', 'type', 'condition']
          }
        },
        {
          name: 'monit_update_test',
          description: 'Update an existing Monit test',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the test to update' },
              condition: { type: 'string', description: 'Updated condition expression' },
              action: { type: 'string', description: 'Updated action', enum: ['alert', 'restart', 'start', 'stop', 'exec', 'unmonitor'] },
              path: { type: 'string', description: 'Updated path for exec action' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'monit_delete_test',
          description: 'Delete a Monit test',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the test to delete' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'monit_add_alert',
          description: 'Add a new Monit alert recipient (email address for notifications)',
          inputSchema: {
            type: 'object',
            properties: {
              recipient: { type: 'string', description: 'Email address for alerts' },
              enabled: { type: 'boolean', description: 'Enable the alert (default: true)', default: true },
              events: {
                type: 'array',
                items: { type: 'string' },
                description: 'Event types to alert on (e.g. connection, resource, status, timeout). Empty = all events.'
              },
              not_on: { type: 'boolean', description: 'If true, alert on everything EXCEPT the listed events', default: false },
              format: { type: 'string', description: 'Alert subject format (supports $SERVICE, $HOST, $EVENT)' },
              reminder: { type: 'string', description: 'Reminder interval in cycles (e.g. "10")' },
              description: { type: 'string', description: 'Alert description' }
            },
            required: ['recipient']
          }
        },
        {
          name: 'monit_update_alert',
          description: 'Update an existing Monit alert recipient',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the alert to update' },
              enabled: { type: 'boolean', description: 'Enable or disable the alert' },
              events: { type: 'array', items: { type: 'string' }, description: 'Replace event types' },
              not_on: { type: 'boolean', description: 'If true, alert on everything EXCEPT the listed events' },
              format: { type: 'string', description: 'Updated subject format' },
              reminder: { type: 'string', description: 'Updated reminder interval' },
              description: { type: 'string', description: 'Updated description' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'monit_delete_alert',
          description: 'Delete a Monit alert recipient',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the alert to delete' }
            },
            required: ['uuid']
          }
        },

        // ACME Certificate Management Tools
        {
          name: 'acme_get_settings',
          description: 'Get full ACME/Let\'s Encrypt configuration — certificates, accounts, validations, automation actions',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'acme_update_certificate',
          description: 'Update certificate settings (renewal interval, restart actions, enable/disable, description)',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the certificate to update' },
              renew_interval: { type: 'string', description: 'Renewal interval in days (e.g. "30")' },
              restart_actions: { type: 'array', items: { type: 'string' }, description: 'UUIDs of automation actions to run after renewal' },
              auto_renewal: { type: 'boolean', description: 'Enable or disable auto-renewal' },
              enabled: { type: 'boolean', description: 'Enable or disable the certificate' },
              description: { type: 'string', description: 'Certificate description' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'acme_renew_certificate',
          description: 'Trigger manual renewal of a specific certificate',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the certificate to renew' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'acme_sign_certificate',
          description: 'Issue/sign a certificate (initial creation or re-issue)',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the certificate to sign' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'acme_revoke_certificate',
          description: 'Revoke a certificate',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the certificate to revoke' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'acme_add_action',
          description: 'Create a new ACME automation action (restart HAProxy, restart web UI, SFTP upload, SSH command, etc.)',
          inputSchema: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Action name' },
              type: {
                type: 'string',
                description: 'Action type (e.g. configd_restart_haproxy, configd_restart_gui, configd_restart_nginx, configd_reload_caddy, configd_upload_sftp, configd_remote_ssh, configd_generic)'
              },
              enabled: { type: 'boolean', description: 'Enable the action (default: true)', default: true },
              description: { type: 'string', description: 'Action description' }
            },
            required: ['name', 'type']
          }
        },
        {
          name: 'acme_delete_action',
          description: 'Delete an ACME automation action',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'UUID of the action to delete' }
            },
            required: ['uuid']
          }
        },

        // System Settings Management

        // Interface Configuration Management
        {
          name: 'interface_list_overview',
          description: 'List all network interfaces with their overview',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'interface_get_config',
          description: 'Get an assigned interface\'s settings (enable, block private/bogon networks, address type, MTU) from Interfaces > Assignments',
          inputSchema: {
            type: 'object',
            properties: {
              interfaceName: { type: 'string', description: 'Identifier (lan, opt3), description (IoT) or device (vlan0.200)' }
            },
            required: ['interfaceName']
          }
        },
        {
          name: 'interface_update_config',
          description: 'Change settings of one assigned interface. Applying reconfigures the interface, which can briefly interrupt traffic on it. Refuses if other interface changes are pending; does nothing if already set.',
          inputSchema: {
            type: 'object',
            properties: {
              interfaceName: { type: 'string', description: 'Identifier (opt3), description (IoT) or device' },
              blockpriv: { type: 'string', enum: ['0', '1'], description: '1 blocks RFC1918 source addresses' },
              blockbogons: { type: 'string', enum: ['0', '1'], description: '1 blocks bogon source addresses' },
              enable: { type: 'string', enum: ['0', '1'], description: '0 disables the interface' },
              descr: { type: 'string', description: 'Description' },
              mtu: { type: 'string', description: 'MTU (576-65535), empty for default' }
            },
            required: ['interfaceName']
          }
        },

        // Routing Diagnostics and Fixes

        // CLI Execution Tools

        // HAProxy Backend Management
        {
          name: 'haproxy_backend_create',
          description: 'Create a new HAProxy backend',
          inputSchema: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Backend name' },
              mode: { type: 'string', enum: ['http', 'tcp'], description: 'Backend mode' },
              balance: {
                type: 'string',
                enum: ['roundrobin', 'leastconn', 'source', 'uri', 'hdr', 'random'],
                description: 'Load balancing algorithm'
              },
              servers: {
                type: 'array',
                description: 'List of backend servers',
                items: {
                  type: 'object',
                  properties: {
                    name: { type: 'string' },
                    address: { type: 'string' },
                    port: { type: 'number' },
                    ssl: { type: 'boolean' },
                    verify: { type: 'string', enum: ['none', 'required'] }
                  },
                  required: ['name', 'address', 'port']
                }
              },
              description: { type: 'string' }
            },
            required: ['name', 'mode', 'balance']
          }
        },
        {
          name: 'haproxy_backend_list',
          description: 'List all HAProxy backends',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'haproxy_backend_delete',
          description: 'Delete an HAProxy backend',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Backend UUID' }
            },
            required: ['uuid']
          }
        },

        // HAProxy Frontend Management
        {
          name: 'haproxy_frontend_create',
          description: 'Create a new HAProxy frontend',
          inputSchema: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Frontend name' },
              bind: { type: 'string', description: 'Bind address (e.g., 0.0.0.0:443)' },
              ssl: { type: 'boolean', description: 'Enable SSL' },
              certificates: {
                type: 'array',
                items: { type: 'string' },
                description: 'Certificate UUIDs or names'
              },
              mode: { type: 'string', enum: ['http', 'tcp'], description: 'Frontend mode' },
              backend: { type: 'string', description: 'Default backend name' },
              acls: {
                type: 'array',
                description: 'Access control lists',
                items: {
                  type: 'object',
                  properties: {
                    name: { type: 'string' },
                    expression: { type: 'string' }
                  },
                  required: ['name', 'expression']
                }
              },
              description: { type: 'string' }
            },
            required: ['name', 'bind', 'mode', 'backend']
          }
        },
        {
          name: 'haproxy_frontend_list',
          description: 'List all HAProxy frontends',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'haproxy_frontend_delete',
          description: 'Delete an HAProxy frontend',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Frontend UUID' }
            },
            required: ['uuid']
          }
        },

        // HAProxy Certificate Management
        {
          name: 'haproxy_certificate_list',
          description: 'List available certificates for HAProxy',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'haproxy_certificate_create',
          description: 'Create a certificate for HAProxy',
          inputSchema: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Certificate name' },
              type: {
                type: 'string',
                enum: ['selfsigned', 'import', 'acme'],
                description: 'Certificate type'
              },
              cn: { type: 'string', description: 'Common name (for self-signed)' },
              san: {
                type: 'array',
                items: { type: 'string' },
                description: 'Subject alternative names'
              },
              certificate: { type: 'string', description: 'Certificate content (for import)' },
              key: { type: 'string', description: 'Private key (for import)' },
              ca: { type: 'string', description: 'CA certificate (for import)' }
            },
            required: ['name', 'type']
          }
        },

        // HAProxy ACL Management
        {
          name: 'haproxy_acl_create',
          description: 'Create an ACL for HAProxy frontend. Supports all OPNsense HAProxy ACL expression types including SNI matching for TCP/SSL passthrough.',
          inputSchema: {
            type: 'object',
            properties: {
              frontend: { type: 'string', description: 'Frontend UUID' },
              name: { type: 'string', description: 'ACL name' },
              expression: {
                type: 'string',
                enum: [
                  // SNI-based expressions (for TCP/SSL passthrough)
                  'ssl_sni', 'ssl_sni_end', 'ssl_sni_beg', 'ssl_sni_sub', 'ssl_sni_reg',
                  // Host-based expressions (for HTTP)
                  'hdr_host', 'hdr_host_end', 'hdr_host_beg', 'hdr_host_sub', 'hdr_host_reg',
                  // Path-based expressions
                  'path', 'path_beg', 'path_end', 'path_sub', 'path_reg', 'path_dir',
                  // URL-based expressions
                  'url', 'url_beg', 'url_end', 'url_sub', 'url_reg',
                  // Source IP expressions
                  'src', 'src_port', 'src_is_local',
                  // Custom expressions
                  'custom_acl',
                  // HTTP method
                  'method',
                  // SSL/TLS
                  'ssl_fc', 'ssl_fc_sni', 'ssl_c_used', 'ssl_c_verify',
                  // Other
                  'nbsrv', 'connslots', 'queue'
                ],
                description: 'ACL expression type. Use ssl_sni_end for suffix matching (e.g., .example.com)'
              },
              value: { type: 'string', description: 'Value to match against (e.g., ".example.com" for ssl_sni_end)' },
              negate: { type: 'boolean', description: 'Negate the ACL condition', default: false }
            },
            required: ['frontend', 'name', 'expression', 'value']
          }
        },

        // HAProxy Action Management
        {
          name: 'haproxy_action_create',
          description: 'Create an action for HAProxy frontend. Supports all OPNsense HAProxy action types including tcp-request for SNI routing.',
          inputSchema: {
            type: 'object',
            properties: {
              frontend: { type: 'string', description: 'Frontend UUID' },
              type: {
                type: 'string',
                enum: [
                  // Backend selection
                  'use_backend',
                  // HTTP actions
                  'redirect', 'add_header', 'set_header', 'del_header', 'replace_header', 'replace_value',
                  // TCP actions (for SNI routing)
                  'tcp-request_content_accept', 'tcp-request_content_reject',
                  'tcp-request_content_use-server', 'tcp-request_inspect-delay',
                  // Connection actions
                  'http-request_deny', 'http-request_tarpit', 'http-request_auth', 'http-request_set-var',
                  // Logging/tracking
                  'http-request_capture', 'http-request_track-sc',
                  // Response actions
                  'http-response_add-header', 'http-response_set-header', 'http-response_del-header'
                ],
                description: 'Action type. Use tcp-request_inspect-delay for SNI inspection setup.'
              },
              backend: { type: 'string', description: 'Backend name or UUID (required for use_backend)' },
              condition: { type: 'string', description: 'ACL condition string (e.g., "if acl_name")' },
              aclNames: {
                type: 'array',
                items: { type: 'string' },
                description: 'Array of ACL names to link to this action'
              },
              operator: {
                type: 'string',
                enum: ['if', 'unless'],
                description: 'Condition operator',
                default: 'if'
              },
              value: { type: 'string', description: 'Action-specific value (e.g., delay in ms for tcp-request_inspect-delay)' }
            },
            required: ['frontend', 'type']
          }
        },

        // HAProxy Stats
        {
          name: 'haproxy_stats',
          description: 'Get HAProxy statistics',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'haproxy_backend_health',
          description: 'Get health status of a specific backend',
          inputSchema: {
            type: 'object',
            properties: {
              backend: { type: 'string', description: 'Backend name' }
            },
            required: ['backend']
          }
        },

        // HAProxy Backend Update
        {
          name: 'haproxy_backend_update',
          description: 'Update an existing HAProxy backend configuration',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Backend UUID' },
              name: { type: 'string', description: 'Backend name' },
              mode: { type: 'string', enum: ['http', 'tcp'], description: 'Backend mode' },
              balance: {
                type: 'string',
                enum: ['roundrobin', 'leastconn', 'source', 'uri', 'hdr', 'random', 'first', 'static-rr'],
                description: 'Load balancing algorithm'
              },
              description: { type: 'string' },
              enabled: { type: 'boolean', description: 'Enable/disable backend' }
            },
            required: ['uuid']
          }
        },

        // HAProxy Backend Get (single)
        {
          name: 'haproxy_backend_get',
          description: 'Get detailed information about a specific HAProxy backend by UUID',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Backend UUID' }
            },
            required: ['uuid']
          }
        },

        // HAProxy Frontend Update
        {
          name: 'haproxy_frontend_update',
          description: 'Update an existing HAProxy frontend configuration',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Frontend UUID' },
              name: { type: 'string', description: 'Frontend name' },
              bind: { type: 'string', description: 'Bind address (e.g., 0.0.0.0:443)' },
              ssl: { type: 'boolean', description: 'Enable SSL' },
              certificates: {
                type: 'array',
                items: { type: 'string' },
                description: 'Certificate UUIDs or names'
              },
              mode: { type: 'string', enum: ['http', 'tcp'], description: 'Frontend mode' },
              backend: { type: 'string', description: 'Default backend name or UUID' },
              description: { type: 'string' },
              enabled: { type: 'boolean', description: 'Enable/disable frontend' },
              tcpInspectDelay: { type: 'number', description: 'TCP inspect delay in ms (for SNI routing)' }
            },
            required: ['uuid']
          }
        },

        // HAProxy Frontend Get (single)
        {
          name: 'haproxy_frontend_get',
          description: 'Get detailed information about a specific HAProxy frontend by UUID',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Frontend UUID' }
            },
            required: ['uuid']
          }
        },

        // HAProxy Server Management
        {
          name: 'haproxy_server_add',
          description: 'Add a server to an HAProxy backend',
          inputSchema: {
            type: 'object',
            properties: {
              backend: { type: 'string', description: 'Backend UUID to add server to' },
              name: { type: 'string', description: 'Server name' },
              address: { type: 'string', description: 'Server IP address or hostname' },
              port: { type: 'number', description: 'Server port' },
              ssl: { type: 'boolean', description: 'Enable SSL for server connection' },
              sslVerify: { type: 'boolean', description: 'Verify SSL certificate' },
              sslSNI: { type: 'string', description: 'SNI hostname to send' },
              sslCA: { type: 'string', description: 'CA certificate UUID for verification' },
              weight: { type: 'number', description: 'Server weight (1-256)' },
              backup: { type: 'boolean', description: 'Mark as backup server' },
              enabled: { type: 'boolean', description: 'Enable/disable server' },
              checkEnabled: { type: 'boolean', description: 'Enable health checks' },
              checkInterval: { type: 'number', description: 'Health check interval in ms' },
              maxConnections: { type: 'number', description: 'Maximum connections' }
            },
            required: ['backend', 'name', 'address', 'port']
          }
        },
        {
          name: 'haproxy_server_update',
          description: 'Update an existing HAProxy server',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Server UUID' },
              name: { type: 'string', description: 'Server name' },
              address: { type: 'string', description: 'Server IP address or hostname' },
              port: { type: 'number', description: 'Server port' },
              ssl: { type: 'boolean', description: 'Enable SSL for server connection' },
              sslVerify: { type: 'boolean', description: 'Verify SSL certificate' },
              sslSNI: { type: 'string', description: 'SNI hostname to send' },
              weight: { type: 'number', description: 'Server weight (1-256)' },
              backup: { type: 'boolean', description: 'Mark as backup server' },
              enabled: { type: 'boolean', description: 'Enable/disable server' },
              checkEnabled: { type: 'boolean', description: 'Enable health checks' },
              maxConnections: { type: 'number', description: 'Maximum connections' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'haproxy_server_delete',
          description: 'Delete an HAProxy server',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Server UUID' }
            },
            required: ['uuid']
          }
        },

        // HAProxy ACL Update/Delete
        {
          name: 'haproxy_acl_update',
          description: 'Update an existing HAProxy ACL',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'ACL UUID' },
              name: { type: 'string', description: 'ACL name' },
              expression: {
                type: 'string',
                enum: [
                  'ssl_sni', 'ssl_sni_end', 'ssl_sni_beg', 'ssl_sni_sub', 'ssl_sni_reg',
                  'hdr_host', 'hdr_host_end', 'hdr_host_beg', 'hdr_host_sub', 'hdr_host_reg',
                  'path', 'path_beg', 'path_end', 'path_sub', 'path_reg', 'path_dir',
                  'url', 'url_beg', 'url_end', 'url_sub', 'url_reg',
                  'src', 'src_port', 'src_is_local',
                  'custom_acl', 'method',
                  'ssl_fc', 'ssl_fc_sni', 'ssl_c_used', 'ssl_c_verify',
                  'nbsrv', 'connslots', 'queue'
                ],
                description: 'ACL expression type'
              },
              value: { type: 'string', description: 'Value to match against' },
              negate: { type: 'boolean', description: 'Negate the ACL condition' },
              enabled: { type: 'boolean', description: 'Enable/disable ACL' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'haproxy_acl_delete',
          description: 'Delete an HAProxy ACL',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'ACL UUID' }
            },
            required: ['uuid']
          }
        },

        // HAProxy Action Update/Delete
        {
          name: 'haproxy_action_update',
          description: 'Update an existing HAProxy action',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Action UUID' },
              type: {
                type: 'string',
                enum: [
                  'use_backend',
                  'redirect', 'add_header', 'set_header', 'del_header', 'replace_header', 'replace_value',
                  'tcp-request_content_accept', 'tcp-request_content_reject',
                  'tcp-request_content_use-server', 'tcp-request_inspect-delay',
                  'http-request_deny', 'http-request_tarpit', 'http-request_auth', 'http-request_set-var',
                  'http-request_capture', 'http-request_track-sc',
                  'http-response_add-header', 'http-response_set-header', 'http-response_del-header'
                ],
                description: 'Action type'
              },
              backend: { type: 'string', description: 'Backend name or UUID (for use_backend)' },
              condition: { type: 'string', description: 'ACL condition string' },
              aclNames: {
                type: 'array',
                items: { type: 'string' },
                description: 'Array of ACL names to link to this action'
              },
              operator: {
                type: 'string',
                enum: ['if', 'unless'],
                description: 'Condition operator'
              },
              value: { type: 'string', description: 'Action-specific value' },
              enabled: { type: 'boolean', description: 'Enable/disable action' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'haproxy_action_delete',
          description: 'Delete an HAProxy action',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Action UUID' }
            },
            required: ['uuid']
          }
        },

        // Macro Recording Tools
        {
          name: 'macro_start_recording',
          description: 'Start recording API calls to create a macro',
          inputSchema: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Macro name' },
              description: { type: 'string', description: 'Macro description' }
            },
            required: ['name', 'description']
          }
        },
        {
          name: 'macro_stop_recording',
          description: 'Stop recording and save the macro',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'macro_list',
          description: 'List all saved macros',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'macro_play',
          description: 'Play a saved macro',
          inputSchema: {
            type: 'object',
            properties: {
              id: { type: 'string', description: 'Macro ID' },
              parameters: { 
                type: 'object', 
                description: 'Parameters to substitute in the macro',
                additionalProperties: true
              },
              dryRun: { 
                type: 'boolean', 
                description: 'Execute in dry-run mode without making actual API calls',
                default: false
              }
            },
            required: ['id']
          }
        },
        {
          name: 'macro_delete',
          description: 'Delete a saved macro',
          inputSchema: {
            type: 'object',
            properties: {
              id: { type: 'string', description: 'Macro ID' }
            },
            required: ['id']
          }
        },
        {
          name: 'macro_analyze',
          description: 'Analyze a macro to detect patterns and parameters',
          inputSchema: {
            type: 'object',
            properties: {
              id: { type: 'string', description: 'Macro ID' }
            },
            required: ['id']
          }
        },
        {
          name: 'macro_generate_tool',
          description: 'Generate an MCP tool definition from a macro',
          inputSchema: {
            type: 'object',
            properties: {
              id: { type: 'string', description: 'Macro ID' },
              save: { 
                type: 'boolean', 
                description: 'Save the generated tool to a file',
                default: false
              }
            },
            required: ['id']
          }
        },
        {
          name: 'macro_export',
          description: 'Export all macros to a file',
          inputSchema: {
            type: 'object',
            properties: {
              path: { type: 'string', description: 'Export file path' }
            },
            required: ['path']
          }
        },
        {
          name: 'macro_import',
          description: 'Import macros from a file',
          inputSchema: {
            type: 'object',
            properties: {
              path: { type: 'string', description: 'Import file path' },
              overwrite: { 
                type: 'boolean', 
                description: 'Overwrite existing macros',
                default: false
              }
            },
            required: ['path']
          }
        },
        
        // IaC Tools (only if enabled)
        ...(this.iacEnabled ? [
          {
            name: 'iac_plan_deployment',
            description: 'Plan infrastructure deployment changes',
            inputSchema: {
              type: 'object',
              properties: {
                name: { 
                  type: 'string',
                  description: 'Deployment name'
                },
                resources: { 
                  type: 'array',
                  description: 'Resources to deploy',
                  items: {
                    type: 'object',
                    properties: {
                      type: { type: 'string' },
                      id: { type: 'string' },
                      name: { type: 'string' },
                      properties: { type: 'object' }
                    },
                    required: ['type', 'id', 'name', 'properties']
                  }
                },
                dryRun: { 
                  type: 'boolean',
                  default: true,
                  description: 'Preview changes without applying'
                }
              },
              required: ['name', 'resources']
            }
          },
          {
            name: 'iac_apply_deployment',
            description: 'Apply a deployment plan',
            inputSchema: {
              type: 'object',
              properties: {
                planId: { 
                  type: 'string',
                  description: 'Plan ID from plan_deployment'
                },
                autoApprove: { 
                  type: 'boolean',
                  default: false,
                  description: 'Skip confirmation'
                }
              },
              required: ['planId']
            }
          },
          {
            name: 'iac_destroy_deployment',
            description: 'Destroy deployed resources',
            inputSchema: {
              type: 'object',
              properties: {
                deploymentId: { 
                  type: 'string',
                  description: 'Deployment to destroy'
                },
                force: { 
                  type: 'boolean',
                  default: false,
                  description: 'Force destruction'
                }
              },
              required: ['deploymentId']
            }
          },
          {
            name: 'iac_list_resource_types',
            description: 'List available resource types',
            inputSchema: {
              type: 'object',
              properties: {
                category: {
                  type: 'string',
                  description: 'Filter by category (network, firewall, services)'
                }
              }
            }
          }
        ] : []),
        
        // SSH Execution Tools
        {
          name: 'ssh_execute',
          description: 'Execute arbitrary command via SSH on OPNsense (full CLI access)',
          inputSchema: {
            type: 'object',
            properties: {
              command: { 
                type: 'string', 
                description: 'Command to execute via SSH' 
              },
              timeout: { 
                type: 'number', 
                description: 'Timeout in milliseconds',
                default: 30000
              },
              sudo: {
                type: 'boolean',
                description: 'Execute command with sudo',
                default: false
              }
            },
            required: ['command']
          }
        },
        {
          name: 'ssh_reload_firewall',
          description: 'Reload firewall rules via SSH',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'ssh_show_routing',
          description: 'Show routing table via SSH',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'ssh_show_pf_rules',
          description: 'Show packet filter rules via SSH',
          inputSchema: {
            type: 'object',
            properties: {
              verbose: {
                type: 'boolean',
                description: 'Show verbose output',
                default: false
              }
            }
          }
        },
        {
          name: 'ssh_backup_config',
          description: 'Backup OPNsense configuration via SSH',
          inputSchema: {
            type: 'object',
            properties: {
              backupName: {
                type: 'string',
                description: 'Optional backup filename'
              }
            }
          }
        },
        {
          name: 'ssh_restore_config',
          description: 'Restore OPNsense configuration via SSH',
          inputSchema: {
            type: 'object',
            properties: {
              backupPath: {
                type: 'string',
                description: 'Path to backup file to restore'
              }
            },
            required: ['backupPath']
          }
        },
        {
          name: 'ssh_system_status',
          description: 'Get comprehensive system status via SSH',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },

        // NAT Management Tools
        {
          name: 'nat_list_outbound',
          description: 'List outbound (source) NAT rules, including the ones OPNsense generates automatically (automatic: true). Before 26.1 this also lists the rules from Firewall > NAT > Outbound (legacy: true, uuid "#<n>"), read from the config backup API.',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'nat_list_one_to_one',
          description: 'List 1:1 NAT rules (OPNsense API)',
          inputSchema: { type: 'object', properties: {} }
        },
        {
          name: 'nat_list_npt',
          description: 'List IPv6 network prefix translation (NPTv6) rules (OPNsense API)',
          inputSchema: { type: 'object', properties: {} }
        },
        {
          name: 'nat_list_port_forwards',
          description: 'List all port forward rules. API from OPNsense 26.1; before that read from the config backup API (legacy: true, uuid "#<n>").',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'nat_get_mode',
          description: 'Get current outbound NAT mode (automatic, hybrid, manual, disabled). API from 26.1.11, config backup API before.',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'nat_set_mode',
          description: 'Set outbound NAT mode (automatic, hybrid, manual, disabled). API from 26.1.11; SSH before.',
          inputSchema: {
            type: 'object',
            properties: {
              mode: {
                type: 'string',
                enum: ['automatic', 'hybrid', 'manual', 'disabled'],
                description: 'NAT mode to set'
              }
            },
            required: ['mode']
          }
        },
        {
          name: 'nat_create_outbound_rule',
          description: 'Create an outbound NAT rule',
          inputSchema: {
            type: 'object',
            properties: {
              interface: { type: 'string', description: 'Outbound interface (e.g., wan)' },
              source_net: { type: 'string', description: 'Source network (e.g., 192.168.1.0/24)' },
              destination_net: { type: 'string', description: 'Destination network (e.g., any)' },
              target: { type: 'string', description: 'NAT target IP (empty for no NAT)' },
              nonat: { type: 'string', description: 'Set to "1" (or true) for no NAT (exception rule)' },
              description: { type: 'string', description: 'Rule description' },
              enabled: { type: 'string', description: '1 (or true) to enable, 0 (or false) to disable', default: '1' }
            },
            required: ['interface', 'source_net', 'destination_net']
          }
        },
        {
          name: 'nat_delete_outbound_rule',
          description: 'Delete a manual outbound NAT rule by uuid, "#<n>" for a legacy rule (before 26.1, needs SSH), or its exact description if that is unique',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'NAT rule UUID (for API mode)' },
              description: { type: 'string', description: 'Exact rule description (used when no uuid is given)' }
            }
          }
        },
        {
          name: 'nat_create_port_forward',
          description: 'Create a port forward rule. API from OPNsense 26.1; before that over SSH, where a unique description is required.',
          inputSchema: {
            type: 'object',
            properties: {
              interface: { type: 'string', description: 'Inbound interface (e.g., wan)' },
              protocol: { type: 'string', enum: ['tcp', 'udp', 'tcp/udp'], description: 'Protocol' },
              destination_port: { type: 'string', description: 'External port(s)' },
              target: { type: 'string', description: 'Internal target IP' },
              local_port: { type: 'string', description: 'Internal port(s)' },
              description: { type: 'string', description: 'Rule description' },
              enabled: { type: 'string', description: '1 (or true) to enable, 0 (or false) to disable', default: '1' }
            },
            required: ['interface', 'protocol', 'destination_port', 'target']
          }
        },
        {
          name: 'nat_delete_port_forward',
          description: 'Delete a port forward rule. API from OPNsense 26.1; SSH before.',
          inputSchema: {
            type: 'object',
            properties: {
              uuid: { type: 'string', description: 'Port forward uuid, "#<n>" from nat_list_port_forwards before 26.1, or its exact unique description' }
            },
            required: ['uuid']
          }
        },
        {
          name: 'nat_analyze_config',
          description: 'Analyze NAT configuration for issues',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'nat_apply_changes',
          description: 'Apply NAT configuration changes',
          inputSchema: {
            type: 'object',
            properties: {}
          }
        },
        {
          name: 'ssh_test_vlan_connectivity',
          description: 'Test connectivity between VLANs',
          inputSchema: {
            type: 'object',
            properties: {
              sourceInterface: {
                type: 'string',
                description: 'Source interface name'
              },
              targetIP: {
                type: 'string',
                description: 'Target IP to test connectivity to'
              }
            },
            required: ['sourceInterface', 'targetIP']
          }
        },
        {
          name: 'ssh_batch_execute',
          description: 'Execute multiple commands in sequence via SSH',
          inputSchema: {
            type: 'object',
            properties: {
              commands: {
                type: 'array',
                items: { type: 'string' },
                description: 'Array of commands to execute'
              },
              stopOnError: {
                type: 'boolean',
                description: 'Stop execution if a command fails',
                default: false
              }
            },
            required: ['commands']
          }
        }
      ];

      // In read-only mode, hide write-capable tools entirely so the model
      // never sees them as an option. This is defense-in-depth: the real
      // enforcement is in OPNSenseAPIClient/SSHExecutor (they reject/simulate
      // mutations regardless of which tool called them), but not exposing the
      // tool at all is a stronger guarantee than trusting every call site.
      const safeTools = getSafetyConfig().readOnly
        ? allTools.filter(t => !WRITE_TOOL_NAMES.has(t.name))
        : allTools;

      // Hide tools whose API the connected firewall's release doesn't have.
      const tools = filterTools(safeTools, { version: this.firmwareVersion, plugins: this.pluginStates });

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
      const versionBlocker = toolBlocker(name, { version: this.firmwareVersion, plugins: this.pluginStates });
      if (versionBlocker) {
        throw new McpError(ErrorCode.InvalidRequest, versionBlocker);
      }

      // Route IaC tools
      if (name.startsWith('iac_')) {
        if (!this.iacEnabled) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'IaC features are disabled. Set IAC_ENABLED=true to enable.'
          );
        }
        return this.handleIaCTool(name, args);
      }

      switch (name) {
        case 'configure': {
          if (!args) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'Configuration parameters are required'
            );
          }
          
          try {
            const config = { ...ConfigSchema.parse(args), ...getSafetyConfig() };
            if (config.readOnly) {
              logger.warn('OPNsense client (re)configured in READ-ONLY mode (OPNSENSE_READ_ONLY=true) — mutating calls will be rejected.');
            } else if (config.dryRun) {
              logger.warn('OPNsense client (re)configured in DRY-RUN mode (OPNSENSE_DRY_RUN=true) — mutating calls will be simulated.');
            }
            const client = new OPNSenseAPIClient(config);
            const test = await client.testConnection();
            const probeDenied = isProbeDeniedByPrivilege(test);
            if (probeDenied) {
              logger.warn(
                'Connectivity probe GET /core/firmware/info was denied (403) for the ' +
                'supplied credentials. Treating them as valid but least-privileged, ' +
                'and configuring anyway.'
              );
            }

            if (test.success || probeDenied) {
              this.client = client;
              this.lastInitError = null;
              await this.detectFirmwareVersion(client, test.version);
              this.vlanResource = new VlanResource(this.client);
              this.firewallRuleResource = new FirewallRuleResource(this.client);
              this.natResource = new NATResource(this.client);
              this.keaDhcpResource = new KeaDhcpResource(this.client);
              this.statusResource = new StatusResource(this.client);
              this.gatewayResource = new GatewayResource(this.client);
              this.firmwareResource = new FirmwareResource(this.client);
              this.dnsblAllowlistResource = new DnsblAllowlistResource(this.client);
              this.packetCaptureResource = new PacketCaptureResource(this.client, async (n) => (await new InterfaceConfigResource(this.client!).listAssignments()).find(r => r.identifier === n.toLowerCase())?.device ?? null);
              this.ruleOrderResource = new RuleOrderResource(this.client);
              this.wireGuardResource = new WireGuardResource(this.client);
              this.dhcpResource = new DhcpLeaseResource(this.client);
              this.dnsBlocklistResource = new DnsBlocklistResource(this.client);
              this.interfaceGroupResource = new InterfaceGroupResource(this.client);
              this.haproxyResource = new HAProxyResource(this.client);
              this.firewallAliasResource = new FirewallAliasResource(this.client);
              this.arpResource = new ArpTableResource(this.client);
              this.firewallLogResource = new FirewallLogResource(this.client);
              
              // Initialize macro recorder
              this.macroRecorder = new MacroRecorder(this.client, process.env.MACRO_STORAGE_PATH);
              this.client.setRecorder((call) => this.macroRecorder?.recordAPICall(call));
              
              // Optional backup manager
              if (process.env.BACKUP_ENABLED !== 'false') {
                this.backupManager = new BackupManager(this.client, process.env.BACKUP_PATH);
              }
              
              // Optional cache manager
              if (process.env.ENABLE_CACHE === 'true') {
                try {
                  this.cacheManager = new MCPCacheManager(this.client, {
                    redisHost: process.env.REDIS_HOST,
                    redisPort: parseInt(process.env.REDIS_PORT || '6379'),
                    postgresHost: process.env.POSTGRES_HOST,
                    postgresPort: parseInt(process.env.POSTGRES_PORT || '5432'),
                    postgresDb: process.env.POSTGRES_DB,
                    postgresUser: process.env.POSTGRES_USER,
                    postgresPassword: process.env.POSTGRES_PASSWORD,
                    cacheTTL: parseInt(process.env.CACHE_TTL || '300'),
                    enableCache: true
                  });
                } catch (error) {
                  logger.debug('Cache not available');
                }
              }
              
              // Re-initialize IaC components if enabled
              if (this.iacEnabled) {
                this.stateStore = new ResourceStateStore();
                this.planner = new DeploymentPlanner();
                this.engine = new ExecutionEngine(this.client);
              }
              
              return {
                content: [{
                  type: 'text',
                  text: probeDenied
                    ? 'Configured. The credentials authenticated, but this key lacks ' +
                      'page-system-firmware-manualupdate so the OPNsense version could ' +
                      'not be read. All tools are registered; any the key is not ' +
                      'privileged for will report their own permission error when used.'
                    : `Successfully connected to OPNsense ${test.version}`
                }]
              };
            } else {
              throw new Error(test.error);
            }
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              `Configuration failed: ${error.message}`
            );
          }
        }

        case 'test_connection': {
          await this.ensureInitialized();
          const status = await this.client!.testConnection();
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(status, null, 2)
            }]
          };
        }

        case 'list_vlans': {
          await this.ensureInitialized();
          const vlans = await this.vlanResource!.list();
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(vlans, null, 2)
            }]
          };
        }

        case 'get_vlan': {
          await this.ensureInitialized();
          if (!args || !args.tag) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'tag parameter is required'
            );
          }
          const vlan = await this.vlanResource!.findByTag(args.tag as string);
          if (!vlan) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              `VLAN ${args.tag} not found`
            );
          }
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(vlan, null, 2)
            }]
          };
        }

        case 'create_vlan': {
          await this.ensureInitialized();
          
          if (!args || !args.interface || !args.tag) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'interface and tag parameters are required'
            );
          }
          
          try {
            const result = await this.vlanResource!.create({
              if: args.interface as string,
              tag: args.tag as string,
              descr: args.description as string || '',
              pcp: args.pcp as string || '0'
            });
            
            return {
              content: [{
                type: 'text',
                text: `Successfully created VLAN ${args.tag} with UUID: ${result.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'delete_vlan': {
          await this.ensureInitialized();
          
          if (!args || !args.tag) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'tag parameter is required'
            );
          }
          
          try {
            await this.vlanResource!.deleteByTag(args.tag as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully deleted VLAN ${args.tag}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'update_vlan': {
          await this.ensureInitialized();
          
          if (!args || !args.tag || !args.description) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'tag and description parameters are required'
            );
          }
          
          try {
            const vlan = await this.vlanResource!.findByTag(args.tag as string);
            if (!vlan || !vlan.uuid) {
              throw new Error(`VLAN ${args.tag} not found`);
            }
            
            await this.vlanResource!.update(vlan.uuid, {
              descr: args.description as string
            });
            
            return {
              content: [{
                type: 'text',
                text: `Successfully updated VLAN ${args.tag}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'list_interface_groups': {
          await this.ensureInitialized();
          const groups = await this.interfaceGroupResource!.list((args?.search as string) || '');
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(groups, null, 2)
            }]
          };
        }

        case 'get_interfaces': {
          await this.ensureInitialized();
          const interfaces = await this.vlanResource!.getAvailableInterfaces();
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(interfaces, null, 2)
            }]
          };
        }

        // Firewall Rule Management
        case 'list_firewall_rules': {
          await this.ensureInitialized();
          const rules = await this.firewallRuleResource!.list();
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(rules, null, 2)
            }]
          };
        }

        case 'get_firewall_rule': {
          await this.ensureInitialized();
          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }
          const rule = await this.firewallRuleResource!.get(args.uuid as string);
          if (!rule) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              `Firewall rule ${args.uuid} not found`
            );
          }
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(rule, null, 2)
            }]
          };
        }

        case 'create_firewall_rule': {
          await this.ensureInitialized();
          
          if (!args || !args.action || !args.interface || !args.direction || 
              !args.protocol || !args.source || !args.destination) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'action, interface, direction, protocol, source, and destination are required'
            );
          }
          
          try {
            const result = await this.firewallRuleResource!.create({
              enabled: args.enabled !== false ? '1' : '0',
              action: args.action as string,
              interface: args.interface as string,
              direction: args.direction as string,
              ipprotocol: 'inet',  // Default to IPv4
              protocol: args.protocol as string,
              source_net: args.source as string,
              source_not: args.sourceNot ? '1' : '0',
              source_port: args.sourcePort as string || '',
              destination_net: args.destination as string,
              destination_not: args.destinationNot ? '1' : '0',
              destination_port: args.destinationPort as string || '',
              description: args.description as string || ''
            });
            
            return {
              content: [{
                type: 'text',
                text: `Successfully created firewall rule with UUID: ${result.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'create_firewall_preset': {
          await this.ensureInitialized();
          
          if (!args || !args.preset || !args.interface) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'preset and interface parameters are required'
            );
          }
          
          try {
            const presetRule = this.firewallRuleResource!.createPreset(
              args.preset as string,
              {
                source: args.source,
                destination: args.destination,
                description: args.description
              }
            );
            
            const result = await this.firewallRuleResource!.create({
              ...presetRule,
              interface: args.interface as string
            } as any);
            
            return {
              content: [{
                type: 'text',
                text: `Successfully created ${args.preset} firewall rule with UUID: ${result.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'update_firewall_rule': {
          await this.ensureInitialized();
          
          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }
          
          try {
            const updates: any = {};
            
            if (args.enabled !== undefined) {
              updates.enabled = args.enabled ? '1' : '0';
            }
            if (args.description !== undefined) {
              updates.description = args.description;
            }
            if (args.source !== undefined) {
              updates.source_net = args.source;
            }
            if (args.destination !== undefined) {
              updates.destination_net = args.destination;
            }
            if (args.sourceNot !== undefined) {
              updates.source_not = args.sourceNot ? '1' : '0';
            }
            if (args.destinationNot !== undefined) {
              updates.destination_not = args.destinationNot ? '1' : '0';
            }
            if (args.sourcePort !== undefined) {
              updates.source_port = args.sourcePort;
            }
            if (args.destinationPort !== undefined) {
              updates.destination_port = args.destinationPort;
            }
            if (args.log !== undefined) {
              updates.log = args.log ? '1' : '0';
            }

            await this.firewallRuleResource!.update(args.uuid as string, updates);
            
            return {
              content: [{
                type: 'text',
                text: `Successfully updated firewall rule ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'delete_firewall_rule': {
          await this.ensureInitialized();
          
          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }
          
          try {
            await this.firewallRuleResource!.delete(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully deleted firewall rule ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'toggle_firewall_rule': {
          await this.ensureInitialized();
          
          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }
          
          try {
            await this.firewallRuleResource!.toggle(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully toggled firewall rule ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'toggle_firewall_rule_log': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            if (args.enable !== undefined) {
              await this.firewallRuleResource!.setLog(args.uuid as string, args.enable as boolean);
              return {
                content: [{
                  type: 'text',
                  text: `Successfully set logging ${args.enable ? 'on' : 'off'} for firewall rule ${args.uuid}`
                }]
              };
            }
            await this.firewallRuleResource!.toggleLog(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully toggled logging for firewall rule ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'get_firewall_log': {
          await this.ensureInitialized();
          const result = await this.firewallLogResource!.getLog((args || {}) as any);
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(result, null, 2)
            }]
          };
        }

        case 'list_firewall_states': {
          await this.ensureInitialized();
          const result = await this.firewallLogResource!.queryStates((args || {}) as any);
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(result, null, 2)
            }]
          };
        }

        case 'find_firewall_rules': {
          await this.ensureInitialized();
          
          if (!args || !args.description) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'description parameter is required'
            );
          }
          
          try {
            const rules = await this.firewallRuleResource!.findByDescription(args.description as string);
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(rules, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        // Backup Management
        case 'list_firewall_aliases': {
          await this.ensureInitialized();
          const aliases = await this.firewallAliasResource!.list((args?.search as string) || '');
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(aliases, null, 2)
            }]
          };
        }

        case 'get_firewall_alias': {
          await this.ensureInitialized();
          if (!args || !args.alias) {
            throw new McpError(ErrorCode.InvalidRequest, 'alias is required');
          }
          const alias = await this.firewallAliasResource!.get(args.alias as string);
          if (!alias) {
            throw new McpError(ErrorCode.InvalidRequest, `Alias ${args.alias} not found`);
          }
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(alias, null, 2)
            }]
          };
        }

        case 'create_firewall_alias': {
          await this.ensureInitialized();
          if (!args || !args.name || !args.type || !Array.isArray(args.content)) {
            throw new McpError(ErrorCode.InvalidRequest, 'name, type and content (array) are required');
          }
          try {
            const result = await this.firewallAliasResource!.create({
              name: args.name as string,
              type: args.type as string,
              content: args.content as string[],
              description: args.description as string | undefined,
              enabled: args.enabled as boolean | undefined
            });
            return {
              content: [{
                type: 'text',
                text: result.dryRun
                  ? `DRY RUN: would have created alias ${args.name}; nothing was sent`
                  : `Created and applied alias ${args.name} (uuid ${result.uuid})`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'update_firewall_alias': {
          await this.ensureInitialized();
          if (!args || !args.alias) {
            throw new McpError(ErrorCode.InvalidRequest, 'alias is required');
          }
          try {
            const alias = await this.firewallAliasResource!.update(args.alias as string, {
              content: args.content as string[] | undefined,
              addEntries: args.addEntries as string[] | undefined,
              removeEntries: args.removeEntries as string[] | undefined,
              description: args.description as string | undefined,
              enabled: args.enabled as boolean | undefined
            });
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(alias, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'delete_firewall_alias': {
          await this.ensureInitialized();
          if (!args || !args.alias) {
            throw new McpError(ErrorCode.InvalidRequest, 'alias is required');
          }
          try {
            const result = await this.firewallAliasResource!.delete(args.alias as string);
            return {
              content: [{
                type: 'text',
                text: result.dryRun
                  ? `DRY RUN: would have deleted alias ${args.alias}; nothing was sent`
                  : `Deleted alias ${args.alias} and applied`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'create_backup': {
          await this.ensureInitialized();
          if (!this.backupManager) {
            throw new McpError(
              ErrorCode.InternalError,
              'Backup manager not enabled.'
            );
          }
          
          try {
            const backup = await this.backupManager.createBackup({
              description: args?.description as string || 'Manual backup from Claude'
            });
            return {
              content: [{
                type: 'text',
                text: `Saved the current configuration to ${backup.path} (${backup.size} bytes, ${backup.time}).`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'list_backups': {
          await this.ensureInitialized();
          if (!this.backupManager) {
            throw new McpError(
              ErrorCode.InternalError,
              'Backup manager not enabled.'
            );
          }
          
          const backups = {
            firewallHistory: await this.backupManager.listRevisions(),
            local: this.backupManager.listLocal()
          };
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(backups, null, 2)
            }]
          };
        }

        case 'restore_backup': {
          await this.ensureInitialized();
          if (!this.backupManager) {
            throw new McpError(
              ErrorCode.InternalError,
              'Backup manager not enabled.'
            );
          }
          
          if (!args || !args.backupId) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'backupId parameter is required'
            );
          }
          
          try {
            const { reverted, dryRun } = await this.backupManager.revertToRevision(args.backupId as string);
            return {
              content: [{
                type: 'text',
                text: dryRun
                  ? `DRY RUN: would have reverted the configuration to ${reverted.id} (${reverted.time}); nothing was sent`
                  : `Reverted the configuration to ${reverted.id} (${reverted.time}: ${reverted.description}). ` +
                    'Only config.xml changed: apply the affected sections (or reboot) for running services to pick it up.'
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        // DHCP Lease Management
        case 'list_kea_subnets': {
          await this.ensureInitialized();
          const subnets = await this.keaDhcpResource!.listSubnets((args?.search as string) || '');
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(subnets, null, 2)
            }]
          };
        }

        case 'list_kea_leases': {
          await this.ensureInitialized();
          const leases = await this.keaDhcpResource!.listLeases({
            search: args?.search as string | undefined,
            interface: args?.interface as string | undefined,
          });
          return { content: [{ type: 'text', text: JSON.stringify(leases, null, 2) }] };
        }

        case 'get_gateway_status':
        case 'get_firmware_status':
        case 'get_wireguard_status':
        case 'list_firewall_rule_order': {
          await this.ensureInitialized();
          try {
            const result =
              name === 'get_gateway_status' ? await this.statusResource!.gateways() :
              name === 'get_firmware_status' ? await this.statusResource!.firmware() :
              name === 'get_wireguard_status' ? await this.wireGuardResource!.overview() :
              await this.ruleOrderResource!.list({
                interface: args?.interface as string | undefined,
                unusedOnly: Boolean(args?.unusedOnly),
                includeAutomatic: Boolean(args?.includeAutomatic),
              });
            return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, `${name} failed: ${error.message}`);
          }
        }

        case 'ping_host':
        case 'traceroute_host': {
          await this.ensureInitialized();
          if (!args?.host) throw new McpError(ErrorCode.InvalidRequest, 'host parameter is required');
          try {
            const result = name === 'ping_host'
              ? await this.statusResource!.ping(args.host as string, {
                  seconds: args.seconds as number | undefined,
                  family: args.family as 'ip' | 'ip6' | undefined,
                  sourceAddress: args.sourceAddress as string | undefined,
                })
              : await this.statusResource!.traceroute(args.host as string, {
                  ipproto: args.ipproto as 'inet' | 'inet6' | undefined,
                  protocol: args.protocol as 'udp' | 'icmp' | undefined,
                  sourceAddress: args.sourceAddress as string | undefined,
                });
            return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, `${name} failed: ${error.message}`);
          }
        }

        case 'clear_firewall_states': {
          await this.ensureInitialized();
          try {
            const res = await this.statusResource!.killStates({
              filter: args?.filter as string | undefined,
              ruleId: args?.ruleId as string | undefined,
            });
            return { content: [{ type: 'text', text: res.dryRun
              ? this.writeDone('Dropped the matching firewall states')
              : `Dropped ${res.dropped ?? 'the matching'} firewall state(s).` }] };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, `clear_firewall_states failed: ${error.message}`);
          }
        }

        case 'capture_packets':
        case 'start_packet_capture':
        case 'list_packet_captures':
        case 'get_packet_capture':
        case 'stop_packet_capture':
        case 'download_packet_capture':
        case 'delete_packet_capture': {
          await this.ensureInitialized();
          const pc = this.packetCaptureResource!;
          const a: any = args ?? {};
          const opts = {
            interfaces: Array.isArray(a.interfaces) ? a.interfaces : (a.interfaces ? [String(a.interfaces)] : []),
            host: a.host, port: a.port, portNot: a.portNot, protocol: a.protocol, protocolNot: a.protocolNot,
            family: a.family, count: a.count, snaplen: a.snaplen, promiscuous: a.promiscuous, description: a.description,
          };
          const needJob = () => { if (!a.jobId) throw new McpError(ErrorCode.InvalidRequest, 'jobId is required'); return String(a.jobId); };
          try {
            let result: any;
            switch (name) {
              case 'capture_packets':
                result = await pc.capture({ ...opts, seconds: a.seconds, detail: a.detail, keep: a.keep });
                break;
              case 'start_packet_capture':
                result = { jobId: await pc.start(opts), note: 'Running. Use get_packet_capture to read it, stop_packet_capture to stop, delete_packet_capture when done.' };
                break;
              case 'list_packet_captures': result = await pc.list(); break;
              case 'get_packet_capture': result = await pc.view(needJob(), a.detail, a.limit); break;
              case 'stop_packet_capture': await pc.stop(needJob()); result = { stopped: a.jobId }; break;
              case 'download_packet_capture': result = { savedTo: await pc.download(needJob(), a.path) }; break;
              default: await pc.remove(needJob()); result = { deleted: a.jobId };
            }
            return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
          } catch (error: any) {
            if (error instanceof McpError) throw error;
            throw new McpError(ErrorCode.InternalError, `${name} failed: ${error.message}`);
          }
        }

        case 'list_gateways': case 'update_gateway': case 'list_gateway_groups': case 'create_gateway_group':
        case 'update_gateway_group': case 'delete_gateway_group': case 'list_routes': case 'delete_route':
        case 'reload_interface': case 'check_firmware_updates': case 'update_firmware': case 'get_firmware_update_progress':
        case 'list_snapshots': case 'create_snapshot': case 'delete_snapshot': case 'list_dnsbl_policies':
        case 'update_dnsbl_allowlist': case 'get_alias_contents': case 'find_aliases_for_ip': {
          await this.ensureInitialized();
          const a: any = args ?? {};
          const gw = this.gatewayResource!, fw = this.firmwareResource!, dns = this.dnsblAllowlistResource!;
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
            reload_interface: () => this.statusResource!.reloadInterface(req('interface')),
            check_firmware_updates: () => fw.check(),
            update_firmware: () => fw.update(),
            get_firmware_update_progress: () => fw.progress(a.lines),
            list_snapshots: () => fw.listSnapshots(),
            create_snapshot: () => fw.createSnapshot(a.name, a.note),
            delete_snapshot: () => fw.deleteSnapshot(req('snapshot')),
            list_dnsbl_policies: () => dns.listPolicies(),
            update_dnsbl_allowlist: () => dns.update(a),
            get_alias_contents: () => this.firewallAliasResource!.liveContents(req('alias'), a.limit),
            find_aliases_for_ip: () => this.firewallAliasResource!.aliasesContaining(req('ip')),
          };
          try {
            const result: any = await handlers[name]();
            const text = result && typeof result === 'object' && result.dryRun === true
              ? this.writeDone(`${name} ${JSON.stringify(result.detail ?? a)}`)
              : JSON.stringify(result, null, 2);
            return { content: [{ type: 'text', text }] };
          } catch (error: any) {
            if (error instanceof McpError) throw error;
            throw new McpError(ErrorCode.InternalError, `${name} failed: ${error.message}`);
          }
        }

        case 'list_kea_reservations': {
          await this.ensureInitialized();
          const reservations = await this.keaDhcpResource!.listReservations(
            (args?.search as string) || '',
            args?.subnet as string | undefined
          );
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(reservations, null, 2)
            }]
          };
        }

        case 'create_kea_reservation': {
          await this.ensureInitialized();
          if (!args || !args.ip || !args.mac) {
            throw new McpError(ErrorCode.InvalidRequest, 'ip and mac are required');
          }
          try {
            const result = await this.keaDhcpResource!.createReservation({
              ip: args.ip as string,
              mac: args.mac as string,
              hostname: args.hostname as string | undefined,
              description: args.description as string | undefined,
              subnet: args.subnet as string | undefined
            });
            return {
              content: [{
                type: 'text',
                text: result.dryRun
                  ? `DRY RUN: would have reserved ${args.ip} for ${args.mac} in ${result.subnet}; nothing was sent`
                  : `Reserved ${args.ip} for ${args.mac} in ${result.subnet} (uuid ${result.uuid}); Kea reconfigured`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'delete_kea_reservation': {
          await this.ensureInitialized();
          if (!args || !args.reservation) {
            throw new McpError(ErrorCode.InvalidRequest, 'reservation is required');
          }
          try {
            const { deleted, dryRun } = await this.keaDhcpResource!.deleteReservation(args.reservation as string);
            return {
              content: [{
                type: 'text',
                text: (dryRun ? 'DRY RUN: would have deleted' : 'Deleted') +
                  ` reservation ${deleted.ip} / ${deleted.mac} (${deleted.hostname || deleted.description || deleted.uuid}) in ${deleted.subnet}`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'list_dhcp_leases': {
          await this.ensureInitialized();
          
          try {
            const leases = await this.dhcpResource!.listLeases();
            
            // Filter by interface if specified
            const filtered = args?.interface 
              ? leases.filter(l => l.if === args.interface)
              : leases;
            
            // Format for display
            const formatted = filtered.map(lease => ({
              hostname: lease.hostname || 'Unknown Device',
              ip: lease.address,
              mac: lease.hwaddr,
              interface: lease.if,
              state: lease.state,
              starts: lease.starts,
              ends: lease.ends,
              deviceInfo: this.dhcpResource!.getDeviceInfo(lease)
            }));
            
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(formatted, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to list DHCP leases: ${error.message}`
            );
          }
        }

        case 'find_device_by_name': {
          await this.ensureInitialized();
          
          if (!args || !args.pattern) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'pattern parameter is required'
            );
          }
          
          try {
            const results = await this.dhcpResource!.findByHostname(args.pattern as string);
            
            if (results.length === 0) {
              return {
                content: [{
                  type: 'text',
                  text: `No devices found matching pattern "${args.pattern}"`
                }]
              };
            }
            
            const formatted = results.map(lease => 
              this.dhcpResource!.formatLease(lease)
            );
            
            return {
              content: [{
                type: 'text',
                text: `Found ${results.length} device(s):\n\n${formatted.join('\n')}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to search devices: ${error.message}`
            );
          }
        }

        case 'find_device_by_mac': {
          await this.ensureInitialized();
          
          if (!args || !args.mac) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'mac parameter is required'
            );
          }
          
          try {
            const results = await this.dhcpResource!.findByMac(args.mac as string);
            
            if (results.length === 0) {
              return {
                content: [{
                  type: 'text',
                  text: `No device found with MAC address "${args.mac}"`
                }]
              };
            }
            
            const formatted = results.map(lease => 
              this.dhcpResource!.formatLease(lease)
            );
            
            return {
              content: [{
                type: 'text',
                text: formatted.join('\n')
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to search by MAC: ${error.message}`
            );
          }
        }

        case 'get_devices_by_interface': {
          await this.ensureInitialized();
          
          try {
            const byInterface = await this.dhcpResource!.getLeasesByInterface();
            
            let output = 'Devices by Interface:\n\n';
            
            for (const [iface, devices] of byInterface) {
              output += `${iface}: ${devices.length} device(s)\n`;
              
              // Show first few devices per interface
              const preview = devices.slice(0, 3);
              for (const device of preview) {
                const hostname = device.hostname || 'Unknown';
                output += `  • ${hostname} (${device.address})\n`;
              }
              
              if (devices.length > 3) {
                output += `  ... and ${devices.length - 3} more\n`;
              }
              
              output += '\n';
            }
            
            return {
              content: [{
                type: 'text',
                text: output
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to group devices: ${error.message}`
            );
          }
        }

        // ARP Table Management
        case 'list_arp_entries': {
          await this.ensureInitialized();
          
          try {
            const entries = await this.arpResource!.list();
            
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(entries, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to list ARP entries: ${error.message}`
            );
          }
        }

        case 'find_arp_by_ip': {
          await this.ensureInitialized();
          
          if (!args || !args.ipPattern) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'ipPattern parameter is required'
            );
          }
          
          try {
            const results = await this.arpResource!.findByIp(args.ipPattern as string);
            
            if (results.length === 0) {
              return {
                content: [{
                  type: 'text',
                  text: `No ARP entries found for IP pattern "${args.ipPattern}"`
                }]
              };
            }
            
            return {
              content: [{
                type: 'text',
                text: `Found ${results.length} ARP entries:\n\n` +
                      results.map(entry => this.arpResource!.formatEntry(entry)).join('\n')
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to search ARP by IP: ${error.message}`
            );
          }
        }

        case 'find_arp_by_mac': {
          await this.ensureInitialized();
          
          if (!args || !args.macPattern) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'macPattern parameter is required'
            );
          }
          
          try {
            const results = await this.arpResource!.findByMac(args.macPattern as string);
            
            if (results.length === 0) {
              return {
                content: [{
                  type: 'text',
                  text: `No ARP entries found for MAC pattern "${args.macPattern}"`
                }]
              };
            }
            
            return {
              content: [{
                type: 'text',
                text: `Found ${results.length} ARP entries:\n\n` +
                      results.map(entry => this.arpResource!.formatEntry(entry)).join('\n')
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to search ARP by MAC: ${error.message}`
            );
          }
        }

        case 'find_arp_by_interface': {
          await this.ensureInitialized();
          
          if (!args || !args.interface) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'interface parameter is required'
            );
          }
          
          try {
            const results = await this.arpResource!.findByInterface(args.interface as string);
            
            if (results.length === 0) {
              return {
                content: [{
                  type: 'text',
                  text: `No ARP entries found on interface "${args.interface}"`
                }]
              };
            }
            
            return {
              content: [{
                type: 'text',
                text: `Found ${results.length} ARP entries on ${args.interface}:\n\n` +
                      results.map(entry => this.arpResource!.formatEntry(entry)).join('\n')
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to search ARP by interface: ${error.message}`
            );
          }
        }

        case 'find_arp_by_hostname': {
          await this.ensureInitialized();
          
          if (!args || !args.pattern) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'pattern parameter is required'
            );
          }
          
          try {
            const results = await this.arpResource!.findByHostname(args.pattern as string);
            
            if (results.length === 0) {
              return {
                content: [{
                  type: 'text',
                  text: `No ARP entries found with hostname pattern "${args.pattern}"`
                }]
              };
            }
            
            return {
              content: [{
                type: 'text',
                text: `Found ${results.length} ARP entries:\n\n` +
                      results.map(entry => this.arpResource!.formatEntry(entry)).join('\n')
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to search ARP by hostname: ${error.message}`
            );
          }
        }

        case 'get_arp_stats': {
          await this.ensureInitialized();
          
          try {
            const stats = await this.arpResource!.getStats();
            
            return {
              content: [{
                type: 'text',
                text: `ARP Table Statistics:\n\n` +
                      `Total entries: ${stats.totalEntries}\n` +
                      `Dynamic entries: ${stats.dynamicEntries}\n` +
                      `Static entries: ${stats.staticEntries}\n` +
                      `Interfaces: ${stats.interfaces.join(', ')}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to get ARP stats: ${error.message}`
            );
          }
        }

        case 'find_devices_on_vlan': {
          await this.ensureInitialized();
          
          if (!args || !args.vlanTag) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'vlanTag parameter is required'
            );
          }
          
          try {
            const results = await this.arpResource!.findOnVlan(args.vlanTag as string);
            
            if (results.length === 0) {
              return {
                content: [{
                  type: 'text',
                  text: `No devices found on VLAN ${args.vlanTag}`
                }]
              };
            }
            
            return {
              content: [{
                type: 'text',
                text: `Found ${results.length} devices on VLAN ${args.vlanTag}:\n\n` +
                      results.map(entry => this.arpResource!.formatEntry(entry)).join('\n')
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to find devices on VLAN: ${error.message}`
            );
          }
        }

        // DNS Blocklist Management
        case 'list_dns_blocklist': {
          await this.ensureInitialized();
          
          try {
            const blocklist = await this.dnsBlocklistResource!.list();
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(blocklist, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to list DNS blocklist: ${error.message}`
            );
          }
        }

        case 'block_domain': {
          await this.ensureInitialized();
          
          if (!args || !args.domain) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'domain parameter is required'
            );
          }
          
          try {
            const result = await this.dnsBlocklistResource!.blockDomain(
              args.domain as string,
              args.description as string
            );
            
            return {
              content: [{
                type: 'text',
                text: `Successfully blocked domain ${args.domain} with UUID: ${result.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'unblock_domain': {
          await this.ensureInitialized();
          
          if (!args || !args.domain) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'domain parameter is required'
            );
          }
          
          try {
            await this.dnsBlocklistResource!.unblockDomain(args.domain as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully unblocked domain ${args.domain}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'block_multiple_domains': {
          await this.ensureInitialized();
          
          if (!args || !args.domains || !Array.isArray(args.domains)) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'domains array parameter is required'
            );
          }
          
          try {
            const result = await this.dnsBlocklistResource!.blockMultipleDomains(
              args.domains as string[],
              args.description as string
            );
            
            return {
              content: [{
                type: 'text',
                text: `Blocked ${result.blocked.length} domains successfully.\n` +
                      (result.failed.length > 0 ? `Failed to block: ${result.failed.join(', ')}` : '')
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'apply_blocklist_category': {
          await this.ensureInitialized();
          
          if (!args || !args.category) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'category parameter is required'
            );
          }
          
          try {
            const result = await this.dnsBlocklistResource!.applyBlocklistCategory(
              args.category as 'adult' | 'malware' | 'ads' | 'social'
            );
            
            return {
              content: [{
                type: 'text',
                text: `Applied ${args.category} blocklist category.\n` +
                      `Blocked ${result.blocked.length} domains successfully.\n` +
                      (result.failed.length > 0 ? `Failed to block: ${result.failed.join(', ')}` : '')
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'search_dns_blocklist': {
          await this.ensureInitialized();
          
          if (!args || !args.pattern) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'pattern parameter is required'
            );
          }
          
          try {
            const results = await this.dnsBlocklistResource!.searchBlocklist(args.pattern as string);
            const totalResults = results.subscriptions.length + results.manualBlocks.length;

            if (totalResults === 0) {
              return {
                content: [{
                  type: 'text',
                  text: `No blocklist entries found matching pattern "${args.pattern}"`
                }]
              };
            }

            const lines: string[] = [];
            if (results.subscriptions.length > 0) {
              lines.push('DNSBL Subscriptions:');
              for (const sub of results.subscriptions) {
                lines.push(`• ${sub.selectedLists.join(', ')} ${sub.enabled ? '(enabled)' : '(disabled)'}` +
                  (sub.description ? ` - ${sub.description}` : ''));
              }
            }
            if (results.manualBlocks.length > 0) {
              if (lines.length > 0) lines.push('');
              lines.push('Manual Blocks:');
              for (const entry of results.manualBlocks) {
                lines.push(`• ${entry.host} ${entry.enabled ? '(enabled)' : '(disabled)'}` +
                  (entry.description ? ` - ${entry.description}` : ''));
              }
            }

            return {
              content: [{
                type: 'text',
                text: `Found ${totalResults} blocklist entries:\n\n${lines.join('\n')}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to search blocklist: ${error.message}`
            );
          }
        }

        case 'toggle_blocklist_entry': {
          await this.ensureInitialized();
          
          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }
          
          try {
            await this.dnsBlocklistResource!.toggleBlocklistEntry(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully toggled blocklist entry ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        // DNSBL Subscription Management
        case 'list_available_dnsbl': {
          await this.ensureInitialized();

          try {
            const available = await this.dnsBlocklistResource!.getAvailableDnsblLists();
            const lines = Object.entries(available)
              .map(([key, name]) => `  ${key}: ${name}`);
            return {
              content: [{
                type: 'text',
                text: `Available DNSBL lists (${lines.length}):\n\n${lines.join('\n')}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to list available DNSBL lists: ${error.message}`
            );
          }
        }

        case 'add_dnsbl_subscription': {
          await this.ensureInitialized();

          if (!args?.list_key) {
            throw new McpError(ErrorCode.InvalidRequest, 'list_key parameter is required');
          }

          try {
            const result = await this.dnsBlocklistResource!.addDnsblSubscription(
              args.list_key as string,
              args.target_uuid as string | undefined
            );
            return {
              content: [{
                type: 'text',
                text: `Added DNSBL subscription to entry ${result.uuid}.\nActive lists: ${result.selectedLists.join(', ')}`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'remove_dnsbl_subscription': {
          await this.ensureInitialized();

          if (!args?.list_key || !args?.target_uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'list_key and target_uuid parameters are required');
          }

          try {
            const result = await this.dnsBlocklistResource!.removeDnsblSubscription(
              args.list_key as string,
              args.target_uuid as string
            );
            if (result.deleted) {
              return {
                content: [{
                  type: 'text',
                  text: `Removed last list from entry — DNSBL entry deleted.`
                }]
              };
            }
            return {
              content: [{
                type: 'text',
                text: `Removed list from entry. Remaining: ${result.remainingLists.join(', ')}`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'update_dnsbl_subscription': {
          await this.ensureInitialized();

          if (!args?.target_uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'target_uuid parameter is required');
          }

          try {
            const result = await this.dnsBlocklistResource!.updateDnsblSubscription(
              args.target_uuid as string,
              {
                listKeys: args.list_keys as string[] | undefined,
                enabled: args.enabled as boolean | undefined,
                description: args.description as string | undefined,
              }
            );
            return {
              content: [{
                type: 'text',
                text: `Updated DNSBL entry ${result.uuid}.\nActive lists: ${result.selectedLists.join(', ')}`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        // HAProxy Service Control
        case 'haproxy_service_control': {
          await this.ensureInitialized();
          
          if (!args || !args.action) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'action parameter is required'
            );
          }
          
          try {
            if (args.action === 'status') {
              const status = await this.haproxyResource!.getServiceStatus();
              return {
                content: [{
                  type: 'text',
                  text: JSON.stringify(status, null, 2)
                }]
              };
            } else {
              const result = await this.haproxyResource!.controlService(args.action as any);
              return {
                content: [{
                  type: 'text',
                  text: `HAProxy service ${args.action} completed: ${result ? 'success' : 'failed'}`
                }]
              };
            }
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              error.message
            );
          }
        }

        // Monit Monitoring
        case 'monit_status': {
          await this.ensureInitialized();
          try {
            const status = await this.monitResource!.getStatus();
            return {
              content: [{ type: 'text', text: JSON.stringify(status, null, 2) }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, `Failed to get Monit status: ${error.message}`);
          }
        }

        case 'monit_get_settings': {
          await this.ensureInitialized();
          try {
            const overview = await this.monitResource!.getOverview();
            return {
              content: [{ type: 'text', text: JSON.stringify(overview, null, 2) }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, `Failed to get Monit settings: ${error.message}`);
          }
        }

        case 'monit_add_service': {
          await this.ensureInitialized();
          if (!args?.name || !args?.type) {
            throw new McpError(ErrorCode.InvalidRequest, 'name and type are required');
          }
          try {
            const result = await this.monitResource!.addService({
              name: args.name as string,
              type: args.type as string,
              enabled: args.enabled as boolean | undefined,
              description: args.description as string | undefined,
              address: args.address as string | undefined,
              path: args.path as string | undefined,
              tests: args.tests as string[] | undefined,
              depends: args.depends as string[] | undefined,
            });
            return {
              content: [{ type: 'text', text: `Monit service created: ${result.uuid}` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'monit_update_service': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            await this.monitResource!.updateService(args.uuid as string, {
              enabled: args.enabled as boolean | undefined,
              description: args.description as string | undefined,
              address: args.address as string | undefined,
              path: args.path as string | undefined,
              tests: args.tests as string[] | undefined,
            });
            return {
              content: [{ type: 'text', text: `Monit service ${args.uuid} updated` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'monit_delete_service': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            await this.monitResource!.deleteService(args.uuid as string);
            return {
              content: [{ type: 'text', text: `Monit service ${args.uuid} deleted` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'monit_add_test': {
          await this.ensureInitialized();
          if (!args?.name || !args?.type || !args?.condition) {
            throw new McpError(ErrorCode.InvalidRequest, 'name, type, and condition are required');
          }
          try {
            const result = await this.monitResource!.addTest({
              name: args.name as string,
              type: args.type as string,
              condition: args.condition as string,
              action: args.action as string | undefined,
              path: args.path as string | undefined,
            });
            return {
              content: [{ type: 'text', text: `Monit test created: ${result.uuid}` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'monit_update_test': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            await this.monitResource!.updateTest(args.uuid as string, {
              condition: args.condition as string | undefined,
              action: args.action as string | undefined,
              path: args.path as string | undefined,
            });
            return {
              content: [{ type: 'text', text: `Monit test ${args.uuid} updated` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'monit_delete_test': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            await this.monitResource!.deleteTest(args.uuid as string);
            return {
              content: [{ type: 'text', text: `Monit test ${args.uuid} deleted` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'monit_add_alert': {
          await this.ensureInitialized();
          if (!args?.recipient) {
            throw new McpError(ErrorCode.InvalidRequest, 'recipient is required');
          }
          try {
            const result = await this.monitResource!.addAlert({
              recipient: args.recipient as string,
              enabled: args.enabled as boolean | undefined,
              events: args.events as string[] | undefined,
              notOn: args.not_on as boolean | undefined,
              format: args.format as string | undefined,
              reminder: args.reminder as string | undefined,
              description: args.description as string | undefined,
            });
            return {
              content: [{ type: 'text', text: `Monit alert created: ${result.uuid}` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'monit_update_alert': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            await this.monitResource!.updateAlert(args.uuid as string, {
              enabled: args.enabled as boolean | undefined,
              events: args.events as string[] | undefined,
              notOn: args.not_on as boolean | undefined,
              format: args.format as string | undefined,
              reminder: args.reminder as string | undefined,
              description: args.description as string | undefined,
            });
            return {
              content: [{ type: 'text', text: `Monit alert ${args.uuid} updated` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'monit_delete_alert': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            await this.monitResource!.deleteAlert(args.uuid as string);
            return {
              content: [{ type: 'text', text: `Monit alert ${args.uuid} deleted` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        // ACME Certificate Management
        case 'acme_get_settings': {
          await this.ensureInitialized();
          try {
            const overview = await this.acmeResource!.getOverview();
            return {
              content: [{ type: 'text', text: JSON.stringify(overview, null, 2) }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, `Failed to get ACME settings: ${error.message}`);
          }
        }

        case 'acme_update_certificate': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            await this.acmeResource!.updateCertificate(args.uuid as string, {
              renewInterval: args.renew_interval as string | undefined,
              restartActions: args.restart_actions as string[] | undefined,
              autoRenewal: args.auto_renewal as boolean | undefined,
              enabled: args.enabled as boolean | undefined,
              description: args.description as string | undefined,
            });
            return {
              content: [{ type: 'text', text: `Certificate ${args.uuid} updated` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'acme_renew_certificate': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            const result = await this.acmeResource!.renewCertificate(args.uuid as string);
            return {
              content: [{ type: 'text', text: `Certificate renewal triggered. Status: ${result.status}` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'acme_sign_certificate': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            const result = await this.acmeResource!.signCertificate(args.uuid as string);
            return {
              content: [{ type: 'text', text: `Certificate signing triggered. Status: ${result.status}` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'acme_revoke_certificate': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            const result = await this.acmeResource!.revokeCertificate(args.uuid as string);
            return {
              content: [{ type: 'text', text: `Certificate revocation triggered. Status: ${result.status}` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'acme_add_action': {
          await this.ensureInitialized();
          if (!args?.name || !args?.type) {
            throw new McpError(ErrorCode.InvalidRequest, 'name and type are required');
          }
          try {
            const result = await this.acmeResource!.addAction({
              name: args.name as string,
              type: args.type as string,
              enabled: args.enabled as boolean | undefined,
              description: args.description as string | undefined,
            });
            return {
              content: [{ type: 'text', text: `ACME action created: ${result.uuid}` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        case 'acme_delete_action': {
          await this.ensureInitialized();
          if (!args?.uuid) {
            throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
          }
          try {
            await this.acmeResource!.deleteAction(args.uuid as string);
            return {
              content: [{ type: 'text', text: `ACME action ${args.uuid} deleted` }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        // System Settings Management
        // Interface Configuration Management
        case 'interface_list_overview': {
          await this.ensureInitialized();
          
          try {
            const interfaces = await this.interfaceConfigResource!.listOverview();
            
            const formatted = interfaces.map(iface => {
              const ipv4 = iface.ipaddr ? `${iface.ipaddr}/${iface.subnet || ''}` : null;
              const ipv6 = iface.ipaddr6 ? `${iface.ipaddr6}/${iface.subnet6 || ''}` : null;
              const addrs = [ipv4, ipv6].filter(Boolean).join(', ') || 'no IP';
              return `${iface.name}: ${iface.device} - ${iface.status} (${addrs})`;
            });
            
            return {
              content: [{
                type: 'text',
                text: `Found ${interfaces.length} interface(s):\n\n${formatted.join('\n')}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to list interfaces: ${error.message}`
            );
          }
        }

        case 'interface_get_config': {
          await this.ensureInitialized();
          if (!args?.interfaceName) {
            throw new McpError(ErrorCode.InvalidRequest, 'interfaceName parameter is required');
          }
          try {
            const config = await this.interfaceConfigResource!.getInterfaceConfig(args.interfaceName as string);
            return {
              content: [{
                type: 'text',
                text: config ? JSON.stringify(config, null, 2) : `Interface ${args.interfaceName} not found`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, `Failed to get interface config: ${error.message}`);
          }
        }

        case 'interface_update_config': {
          await this.ensureInitialized();
          if (!args?.interfaceName) {
            throw new McpError(ErrorCode.InvalidRequest, 'interfaceName parameter is required');
          }
          const change: Record<string, string> = {};
          for (const key of InterfaceConfigResource.UPDATABLE) {
            if (args[key] !== undefined) change[key] = String(args[key]);
          }
          if (!Object.keys(change).length) {
            throw new McpError(ErrorCode.InvalidRequest,
              `Nothing to change; give one of ${InterfaceConfigResource.UPDATABLE.join(', ')}`);
          }
          try {
            const result = await this.interfaceConfigResource!.updateInterfaceConfig(args.interfaceName as string, change);
            return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, `interface_update_config failed: ${error.message}`);
          }
        }

        // CLI Execution Tools
        // SSH Execution Tools
        case 'ssh_execute': {
          await this.ensureInitialized();
          
          if (!args || !args.command) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'command parameter is required'
            );
          }
          
          try {
            const result = await this.sshExecutor!.execute(
              args.command as string,
              {
                timeout: args.timeout as number,
                sudo: args.sudo as boolean
              }
            );
            
            return {
              content: [{
                type: 'text',
                text: result.success ? 
                  `✅ SSH Command executed successfully (exit code: ${result.exitCode}):\n${result.stdout}\n${result.stderr ? `\nStderr:\n${result.stderr}` : ''}` :
                  `❌ SSH Command failed (exit code: ${result.exitCode}):\n${result.stderr || 'No error output'}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to execute SSH command: ${error.message}`
            );
          }
        }

        case 'ssh_reload_firewall': {
          await this.ensureInitialized();
          
          try {
            const result = await this.sshExecutor!.execute('configctl filter reload && pfctl -f /tmp/rules.debug');
            
            return {
              content: [{
                type: 'text',
                text: result.success ? 
                  `✅ Firewall reloaded successfully via SSH` :
                  `❌ Failed to reload firewall: ${result.stderr}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to reload firewall via SSH: ${error.message}`
            );
          }
        }

        case 'ssh_show_routing': {
          await this.ensureInitialized();
          
          try {
            const result = await this.sshExecutor!.getRoutingTable();
            
            return {
              content: [{
                type: 'text',
                text: result.success ? 
                  `Routing Table (via SSH):\n${result.stdout}` :
                  `Failed to get routing table: ${result.stderr}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to get routing table via SSH: ${error.message}`
            );
          }
        }

        case 'ssh_show_pf_rules': {
          await this.ensureInitialized();
          
          try {
            const result = await this.sshExecutor!.showPfRules({
              verbose: args?.verbose as boolean
            });
            
            return {
              content: [{
                type: 'text',
                text: result.success ? 
                  `Packet Filter Rules:\n${result.stdout}` :
                  `Failed to get PF rules: ${result.stderr}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to get PF rules via SSH: ${error.message}`
            );
          }
        }

        case 'ssh_backup_config': {
          await this.ensureInitialized();
          
          try {
            const result = await this.sshExecutor!.backupConfig(
              args?.backupName as string
            );
            
            return {
              content: [{
                type: 'text',
                text: result.success ? 
                  `✅ Configuration backed up successfully:\n${result.stdout}` :
                  `❌ Backup failed: ${result.stderr}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to backup config via SSH: ${error.message}`
            );
          }
        }

        case 'ssh_restore_config': {
          await this.ensureInitialized();
          
          if (!args || !args.backupPath) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'backupPath parameter is required'
            );
          }
          
          try {
            const result = await this.sshExecutor!.restoreConfig(
              args.backupPath as string
            );
            
            return {
              content: [{
                type: 'text',
                text: result.success ? 
                  `✅ Configuration restored successfully:\n${result.stdout}` :
                  `❌ Restore failed: ${result.stderr}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to restore config via SSH: ${error.message}`
            );
          }
        }

        case 'ssh_system_status': {
          await this.ensureInitialized();
          
          try {
            const result = await this.sshExecutor!.getSystemStatus();
            
            return {
              content: [{
                type: 'text',
                text: result.success ? 
                  `System Status:\n${result.stdout}` :
                  `Failed to get system status: ${result.stderr}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to get system status via SSH: ${error.message}`
            );
          }
        }

        case 'ssh_test_vlan_connectivity': {
          await this.ensureInitialized();
          
          if (!args || !args.sourceInterface || !args.targetIP) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'sourceInterface and targetIP parameters are required'
            );
          }
          
          try {
            const result = await this.sshExecutor!.testVLANConnectivity(
              args.sourceInterface as string,
              args.targetIP as string
            );
            
            return {
              content: [{
                type: 'text',
                text: result.success ? 
                  `VLAN Connectivity Test:\n${result.stdout}` :
                  `Connectivity test failed: ${result.stderr}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to test VLAN connectivity via SSH: ${error.message}`
            );
          }
        }

        case 'ssh_batch_execute': {
          await this.ensureInitialized();
          
          if (!args || !args.commands || !Array.isArray(args.commands)) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'commands array parameter is required'
            );
          }
          
          try {
            const result = await this.sshExecutor!.executeBatch(
              args.commands as string[],
              {
                stopOnError: args.stopOnError as boolean
              }
            );
            
            const commands = args.commands as string[];
            const output = result.results.map((r, i) => 
              `Command ${i + 1}: ${commands[i]}\n` +
              `Status: ${r.success ? '✅ Success' : '❌ Failed'}\n` +
              `Exit Code: ${r.exitCode}\n` +
              `${r.stdout ? `Output:\n${r.stdout}\n` : ''}` +
              `${r.stderr ? `Error:\n${r.stderr}\n` : ''}`
            ).join('\n---\n');
            
            return {
              content: [{
                type: 'text',
                text: `Batch Execution ${result.success ? 'Completed' : 'Failed'}:\n\n${output}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to execute batch commands via SSH: ${error.message}`
            );
          }
        }

        // HAProxy Backend Management
        case 'haproxy_backend_create': {
          await this.ensureInitialized();
          
          if (!args || !args.name || !args.mode || !args.balance) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'name, mode, and balance parameters are required'
            );
          }
          
          try {
            const result = await this.haproxyResource!.createBackend({
              name: args.name as string,
              mode: args.mode as 'http' | 'tcp',
              balance: args.balance as any,
              servers: args.servers as any[] || [],
              description: args.description as string
            });
            
            return {
              content: [{
                type: 'text',
                text: `Successfully created HAProxy backend ${args.name} with UUID: ${result.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'haproxy_backend_list': {
          await this.ensureInitialized();
          
          try {
            const backends = await this.haproxyResource!.listBackends();
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(backends, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              error.message
            );
          }
        }

        case 'haproxy_backend_delete': {
          await this.ensureInitialized();
          
          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }
          
          try {
            await this.haproxyResource!.deleteBackend(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully deleted HAProxy backend ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        // HAProxy Frontend Management
        case 'haproxy_frontend_create': {
          await this.ensureInitialized();
          
          if (!args || !args.name || !args.bind || !args.mode || !args.backend) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'name, bind, mode, and backend parameters are required'
            );
          }
          
          try {
            const result = await this.haproxyResource!.createFrontend({
              name: args.name as string,
              bind: args.bind as string,
              mode: args.mode as 'http' | 'tcp',
              backend: args.backend as string,
              acls: args.acls as any[] || [],
              description: args.description as string,
              bindOptions: {
                ssl: args.ssl as boolean,
                certificates: args.certificates as string[] || []
              }
            });
            
            return {
              content: [{
                type: 'text',
                text: `Successfully created HAProxy frontend ${args.name} with UUID: ${result.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'haproxy_frontend_list': {
          await this.ensureInitialized();
          
          try {
            const frontends = await this.haproxyResource!.listFrontends();
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(frontends, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              error.message
            );
          }
        }

        case 'haproxy_frontend_delete': {
          await this.ensureInitialized();
          
          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }
          
          try {
            await this.haproxyResource!.deleteFrontend(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully deleted HAProxy frontend ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        // HAProxy Certificate Management
        case 'haproxy_certificate_list': {
          await this.ensureInitialized();
          
          try {
            const certificates = await this.haproxyResource!.listCertificates();
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(certificates, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              error.message
            );
          }
        }

        case 'haproxy_certificate_create': {
          await this.ensureInitialized();
          
          if (!args || !args.name || !args.type) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'name and type parameters are required'
            );
          }
          
          try {
            const result = await this.haproxyResource!.createCertificate({
              name: args.name as string,
              type: args.type as any,
              cn: args.cn as string,
              san: args.san as string[],
              certificate: args.certificate as string,
              key: args.key as string,
              ca: args.ca as string
            });
            
            return {
              content: [{
                type: 'text',
                text: `Successfully created certificate ${args.name} with UUID: ${result.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        // HAProxy ACL Management
        case 'haproxy_acl_create': {
          await this.ensureInitialized();

          if (!args || !args.frontend || !args.name || !args.expression || !args.value) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'frontend, name, expression, and value parameters are required'
            );
          }

          try {
            const result = await this.haproxyResource!.addACLToFrontend(
              args.frontend as string,
              {
                name: args.name as string,
                expression: args.expression as any,
                value: args.value as string,
                negate: args.negate as boolean | undefined
              }
            );

            return {
              content: [{
                type: 'text',
                text: `Successfully created ACL "${args.name}" (${args.expression}: ${args.value}) with UUID: ${result.uuid}`
              }]
            };
          } catch (error: any) {
            // Return detailed error information
            const errorDetails = error.details ? `\nDetails: ${JSON.stringify(error.details)}` : '';
            throw new McpError(
              ErrorCode.InvalidRequest,
              `${error.message}${errorDetails}`
            );
          }
        }

        // HAProxy Action Management
        case 'haproxy_action_create': {
          await this.ensureInitialized();

          if (!args || !args.frontend || !args.type) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'frontend and type parameters are required'
            );
          }

          try {
            const result = await this.haproxyResource!.addActionToFrontend(
              args.frontend as string,
              {
                type: args.type as any,
                backend: args.backend as string | undefined,
                condition: args.condition as string | undefined,
                aclNames: args.aclNames as string[] | undefined,
                operator: args.operator as 'if' | 'unless' | undefined,
                value: args.value as string | undefined
              }
            );

            return {
              content: [{
                type: 'text',
                text: `Successfully created action (${args.type}) with UUID: ${result.uuid}`
              }]
            };
          } catch (error: any) {
            // Return detailed error information
            const errorDetails = error.details ? `\nDetails: ${JSON.stringify(error.details)}` : '';
            throw new McpError(
              ErrorCode.InvalidRequest,
              `${error.message}${errorDetails}`
            );
          }
        }

        // HAProxy Stats
        case 'haproxy_stats': {
          await this.ensureInitialized();
          
          try {
            const stats = await this.haproxyResource!.getStats();
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(stats, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              error.message
            );
          }
        }

        case 'haproxy_backend_health': {
          await this.ensureInitialized();
          
          if (!args || !args.backend) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'backend parameter is required'
            );
          }
          
          try {
            const health = await this.haproxyResource!.getBackendHealth(args.backend as string);
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(health, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              error.message
            );
          }
        }

        // HAProxy Backend Update
        case 'haproxy_backend_update': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            const updates: Record<string, any> = {};
            if (args.name !== undefined) updates.name = args.name;
            if (args.mode !== undefined) updates.mode = args.mode;
            if (args.balance !== undefined) updates.balance = args.balance;
            if (args.description !== undefined) updates.description = args.description;
            if (args.enabled !== undefined) updates.enabled = args.enabled;

            await this.haproxyResource!.updateBackend(args.uuid as string, updates);
            return {
              content: [{
                type: 'text',
                text: `Successfully updated HAProxy backend ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        // HAProxy Backend Get
        case 'haproxy_backend_get': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            const backend = await this.haproxyResource!.getBackend(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(backend, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, error.message);
          }
        }

        // HAProxy Frontend Update
        case 'haproxy_frontend_update': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            const updates: Record<string, any> = {};
            if (args.name !== undefined) updates.name = args.name;
            if (args.bind !== undefined) updates.bind = args.bind;
            if (args.mode !== undefined) updates.mode = args.mode;
            if (args.backend !== undefined) updates.backend = args.backend;
            if (args.description !== undefined) updates.description = args.description;
            if (args.enabled !== undefined) updates.enabled = args.enabled;
            if (args.tcpInspectDelay !== undefined) updates.tcpInspectDelay = args.tcpInspectDelay;
            if (args.ssl !== undefined || args.certificates !== undefined) {
              updates.bindOptions = {
                ssl: args.ssl as boolean | undefined,
                certificates: args.certificates as string[] | undefined
              };
            }

            await this.haproxyResource!.updateFrontend(args.uuid as string, updates);
            return {
              content: [{
                type: 'text',
                text: `Successfully updated HAProxy frontend ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        // HAProxy Frontend Get
        case 'haproxy_frontend_get': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            const frontend = await this.haproxyResource!.getFrontend(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(frontend, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, error.message);
          }
        }

        // HAProxy Server Add
        case 'haproxy_server_add': {
          await this.ensureInitialized();

          if (!args || !args.backend || !args.name || !args.address || !args.port) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'backend, name, address, and port parameters are required'
            );
          }

          try {
            const server: Record<string, any> = {
              name: args.name as string,
              address: args.address as string,
              port: args.port as number
            };
            if (args.ssl !== undefined) server.ssl = args.ssl;
            if (args.sslVerify !== undefined) server.sslVerify = args.sslVerify;
            if (args.sslSNI !== undefined) server.sslSNI = args.sslSNI;
            if (args.sslCA !== undefined) server.sslCA = args.sslCA;
            if (args.weight !== undefined) server.weight = args.weight;
            if (args.backup !== undefined) server.backup = args.backup;
            if (args.enabled !== undefined) server.enabled = args.enabled;
            if (args.checkEnabled !== undefined) server.checkEnabled = args.checkEnabled;
            if (args.checkInterval !== undefined) server.checkInterval = args.checkInterval;
            if (args.maxConnections !== undefined) server.maxConnections = args.maxConnections;

            const result = await this.haproxyResource!.addServerToBackend(
              args.backend as string,
              server as any
            );
            return {
              content: [{
                type: 'text',
                text: `Successfully added server "${args.name}" to backend ${args.backend} with UUID: ${result.uuid}`
              }]
            };
          } catch (error: any) {
            const errorDetails = error.details ? `\nDetails: ${JSON.stringify(error.details)}` : '';
            throw new McpError(ErrorCode.InvalidRequest, `${error.message}${errorDetails}`);
          }
        }

        // HAProxy Server Update
        case 'haproxy_server_update': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            const updates: Record<string, any> = {};
            if (args.name !== undefined) updates.name = args.name;
            if (args.address !== undefined) updates.address = args.address;
            if (args.port !== undefined) updates.port = args.port;
            if (args.ssl !== undefined) updates.ssl = args.ssl;
            if (args.sslVerify !== undefined) updates.sslVerify = args.sslVerify;
            if (args.sslSNI !== undefined) updates.sslSNI = args.sslSNI;
            if (args.weight !== undefined) updates.weight = args.weight;
            if (args.backup !== undefined) updates.backup = args.backup;
            if (args.enabled !== undefined) updates.enabled = args.enabled;
            if (args.checkEnabled !== undefined) updates.checkEnabled = args.checkEnabled;
            if (args.maxConnections !== undefined) updates.maxConnections = args.maxConnections;

            await this.haproxyResource!.updateServer(args.uuid as string, updates);
            return {
              content: [{
                type: 'text',
                text: `Successfully updated HAProxy server ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        // HAProxy Server Delete
        case 'haproxy_server_delete': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            await this.haproxyResource!.deleteServer(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully deleted HAProxy server ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        // HAProxy ACL Update
        case 'haproxy_acl_update': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            const updates: Record<string, any> = {};
            if (args.name !== undefined) updates.name = args.name;
            if (args.expression !== undefined) updates.expression = args.expression;
            if (args.value !== undefined) updates.value = args.value;
            if (args.negate !== undefined) updates.negate = args.negate;
            if (args.enabled !== undefined) updates.enabled = args.enabled;

            await this.haproxyResource!.updateACL(args.uuid as string, updates);
            return {
              content: [{
                type: 'text',
                text: `Successfully updated HAProxy ACL ${args.uuid}`
              }]
            };
          } catch (error: any) {
            const errorDetails = error.details ? `\nDetails: ${JSON.stringify(error.details)}` : '';
            throw new McpError(ErrorCode.InvalidRequest, `${error.message}${errorDetails}`);
          }
        }

        // HAProxy ACL Delete
        case 'haproxy_acl_delete': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            await this.haproxyResource!.deleteACL(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully deleted HAProxy ACL ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        // HAProxy Action Update
        case 'haproxy_action_update': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            const updates: Record<string, any> = {};
            if (args.type !== undefined) updates.type = args.type;
            if (args.backend !== undefined) updates.backend = args.backend;
            if (args.condition !== undefined) updates.condition = args.condition;
            if (args.aclNames !== undefined) updates.aclNames = args.aclNames;
            if (args.operator !== undefined) updates.operator = args.operator;
            if (args.value !== undefined) updates.value = args.value;
            if (args.enabled !== undefined) updates.enabled = args.enabled;

            await this.haproxyResource!.updateAction(args.uuid as string, updates);
            return {
              content: [{
                type: 'text',
                text: `Successfully updated HAProxy action ${args.uuid}`
              }]
            };
          } catch (error: any) {
            const errorDetails = error.details ? `\nDetails: ${JSON.stringify(error.details)}` : '';
            throw new McpError(ErrorCode.InvalidRequest, `${error.message}${errorDetails}`);
          }
        }

        // HAProxy Action Delete
        case 'haproxy_action_delete': {
          await this.ensureInitialized();

          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }

          try {
            await this.haproxyResource!.deleteAction(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully deleted HAProxy action ${args.uuid}`
              }]
            };
          } catch (error: any) {
            throw new McpError(ErrorCode.InvalidRequest, error.message);
          }
        }

        // Macro Recording Tools
        case 'macro_start_recording': {
          await this.ensureInitialized();

          if (!args || !args.name || !args.description) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'name and description parameters are required'
            );
          }
          
          try {
            this.macroRecorder!.startRecording(args.name as string, args.description as string);
            return {
              content: [{
                type: 'text',
                text: `Started recording macro: ${args.name}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'macro_stop_recording': {
          await this.ensureInitialized();
          
          try {
            const recording = this.macroRecorder!.stopRecording();
            if (!recording) {
              throw new Error('No recording in progress');
            }
            
            await this.macroRecorder!.saveMacro(recording);
            
            return {
              content: [{
                type: 'text',
                text: `Stopped recording and saved macro: ${recording.name}\nID: ${recording.id}\nCalls recorded: ${recording.calls.length}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'macro_list': {
          await this.ensureInitialized();
          
          try {
            const macros = await this.macroRecorder!.listMacros();
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(macros.map(m => ({
                  id: m.id,
                  name: m.name,
                  description: m.description,
                  created: m.created,
                  callCount: m.calls.length,
                  parameters: m.parameters.length
                })), null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              error.message
            );
          }
        }

        case 'macro_play': {
          await this.ensureInitialized();
          
          if (!args || !args.id) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'id parameter is required'
            );
          }
          
          try {
            const results = await this.macroRecorder!.playMacro(args.id as string, {
              parameters: args.parameters as Record<string, any>,
              dryRun: args.dryRun as boolean
            });
            
            const summary = results.map((r, i) => ({
              step: i + 1,
              method: r.call.method,
              path: r.call.path,
              success: !r.error,
              dryRun: r.dryRun,
              duration: r.duration
            }));
            
            return {
              content: [{
                type: 'text',
                text: `Macro playback ${args.dryRun ? '(dry run) ' : ''}completed:\n${JSON.stringify(summary, null, 2)}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'macro_delete': {
          await this.ensureInitialized();
          
          if (!args || !args.id) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'id parameter is required'
            );
          }
          
          try {
            await this.macroRecorder!.deleteMacro(args.id as string);
            return {
              content: [{
                type: 'text',
                text: `Successfully deleted macro ${args.id}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'macro_analyze': {
          await this.ensureInitialized();
          
          if (!args || !args.id) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'id parameter is required'
            );
          }
          
          try {
            const macro = await this.macroRecorder!.loadMacro(args.id as string);
            if (!macro) {
              throw new Error(`Macro ${args.id} not found`);
            }
            
            const analysis = this.macroRecorder!.analyzeMacro(macro);
            
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(analysis, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'macro_generate_tool': {
          await this.ensureInitialized();
          
          if (!args || !args.id) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'id parameter is required'
            );
          }
          
          try {
            const macro = await this.macroRecorder!.loadMacro(args.id as string);
            if (!macro) {
              throw new Error(`Macro ${args.id} not found`);
            }
            
            const tool = this.macroRecorder!.generateTool(macro);
            
            if (args.save) {
              // Save to a file
              const fs = await import('fs/promises');
              const path = await import('path');
              const filename = path.default.join(
                process.cwd(),
                'generated-tools',
                `${tool.name}.ts`
              );
              
              await fs.mkdir(path.default.dirname(filename), { recursive: true });
              await fs.writeFile(filename, tool.implementation || '');
              
              return {
                content: [{
                  type: 'text',
                  text: `Generated tool saved to: ${filename}\n\nTool Definition:\n${JSON.stringify(tool, null, 2)}`
                }]
              };
            }
            
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(tool, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'macro_export': {
          await this.ensureInitialized();
          
          if (!args || !args.path) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'path parameter is required'
            );
          }
          
          try {
            const storage = (this.macroRecorder as any).storage;
            await storage.exportAll(args.path as string);
            
            return {
              content: [{
                type: 'text',
                text: `Successfully exported macros to: ${args.path}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        case 'macro_import': {
          await this.ensureInitialized();
          
          if (!args || !args.path) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'path parameter is required'
            );
          }
          
          try {
            const storage = (this.macroRecorder as any).storage;
            const imported = await storage.importAll(
              args.path as string,
              args.overwrite as boolean
            );
            
            return {
              content: [{
                type: 'text',
                text: `Successfully imported ${imported} macro(s) from: ${args.path}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              error.message
            );
          }
        }

        // NAT Management Handlers
        case 'nat_list_outbound': {
          await this.ensureInitialized();
          
          try {
            const rules = await this.natResource!.listOutboundRules();
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(rules, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to list outbound NAT rules: ${error.message}`
            );
          }
        }

        case 'nat_list_one_to_one':
        case 'nat_list_npt': {
          await this.ensureInitialized();
          try {
            const rules = name === 'nat_list_npt'
              ? await this.natResource!.listNPTRules()
              : await this.natResource!.listOneToOneRules();
            return { content: [{ type: 'text', text: JSON.stringify(rules, null, 2) }] };
          } catch (error: any) {
            throw new McpError(ErrorCode.InternalError, `${name} failed: ${error.message}`);
          }
        }

        case 'nat_list_port_forwards': {
          await this.ensureInitialized();
          
          try {
            const rules = await this.natResource!.listPortForwards();
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(rules, null, 2)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to list port forward rules: ${error.message}`
            );
          }
        }

        case 'nat_get_mode': {
          await this.ensureInitialized();
          
          try {
            const mode = await this.natResource!.getOutboundMode();
            return {
              content: [{
                type: 'text',
                text: `Current NAT mode: ${mode}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to get NAT mode: ${error.message}`
            );
          }
        }

        case 'nat_set_mode': {
          await this.ensureInitialized();
          
          if (!args || !args.mode) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'mode parameter is required'
            );
          }
          
          try {
            const success = await this.natResource!.setOutboundMode(args.mode as any);
            return {
              content: [{
                type: 'text',
                text: success ? 
                  this.writeDone(`NAT mode set to: ${args.mode}`) :
                  `❌ Failed to set NAT mode to: ${args.mode}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to set NAT mode: ${error.message}`
            );
          }
        }

        case 'nat_create_outbound_rule': {
          await this.ensureInitialized();
          
          if (!args || !args.interface || !args.source_net || !args.destination_net) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'interface, source_net, and destination_net parameters are required'
            );
          }
          
          try {
            const result = await this.natResource!.createOutboundRule({
              interface: args.interface as string,
              source_net: args.source_net as string,
              destination_net: args.destination_net as string,
              target: args.target as string,
              nonat: flag(args.nonat, '0'),
              description: args.description as string,
              enabled: flag(args.enabled, '1')
            });
            
            return {
              content: [{
                type: 'text',
                text: this.writeDone(`Created outbound NAT rule with UUID: ${result.uuid}`)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to create outbound NAT rule: ${error.message}`
            );
          }
        }

        case 'nat_delete_outbound_rule': {
          await this.ensureInitialized();
          
          if (!args || (!args.uuid && !args.description)) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'Either uuid (for API mode) or description (for SSH mode) parameter is required'
            );
          }
          
          try {
            // Use description for SSH mode, UUID for API mode
            const identifier = args.description || args.uuid;
            await this.natResource!.deleteOutboundRule(identifier as string);
            return {
              content: [{
                type: 'text',
                text: this.writeDone(`Deleted outbound NAT rule: ${identifier}`)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to delete outbound NAT rule: ${error.message}`
            );
          }
        }

        case 'nat_create_port_forward': {
          await this.ensureInitialized();
          
          if (!args || !args.interface || !args.protocol || !args.destination_port || !args.target) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'interface, protocol, destination_port, and target parameters are required'
            );
          }
          
          try {
            const result = await this.natResource!.createPortForward({
              interface: args.interface as string,
              protocol: args.protocol as string,
              destination_port: args.destination_port as string,
              target: args.target as string,
              local_port: args.local_port as string || args.destination_port as string,
              description: args.description as string,
              enabled: flag(args.enabled, '1')
            });
            
            return {
              content: [{
                type: 'text',
                text: this.writeDone(`Created port forward rule with UUID: ${result.uuid}`)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to create port forward: ${error.message}`
            );
          }
        }

        case 'nat_delete_port_forward': {
          await this.ensureInitialized();
          
          if (!args || !args.uuid) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              'uuid parameter is required'
            );
          }
          
          try {
            await this.natResource!.deletePortForward(args.uuid as string);
            return {
              content: [{
                type: 'text',
                text: this.writeDone(`Deleted port forward rule: ${args.uuid}`)
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to delete port forward: ${error.message}`
            );
          }
        }

        case 'nat_analyze_config': {
          await this.ensureInitialized();
          
          try {
            const analysis = await this.natResource!.analyzeNATConfiguration();
            return {
              content: [{
                type: 'text',
                text: `NAT Configuration Analysis:
                
Mode: ${analysis.mode}

Rules:
- Outbound: ${analysis.rules.outbound}
- Port Forwards: ${analysis.rules.portForwards}
- One-to-One: ${analysis.rules.oneToOne}
- NPT (IPv6): ${analysis.rules.npt}

Issues:
${analysis.issues.length > 0 ? analysis.issues.map(i => `- ${i}`).join('\n') : '- No issues detected'}

Recommendations:
${analysis.recommendations.length > 0 ? analysis.recommendations.map(r => `- ${r}`).join('\n') : '- No recommendations'}`
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to analyze NAT configuration: ${error.message}`
            );
          }
        }

        case 'nat_apply_changes': {
          await this.ensureInitialized();
          
          try {
            await this.natResource!.applyNATChanges();
            return {
              content: [{
                type: 'text',
                text: this.writeDone('NAT configuration changes applied')
              }]
            };
          } catch (error: any) {
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to apply NAT changes: ${error.message}`
            );
          }
        }

        default:
          throw new McpError(
            ErrorCode.MethodNotFound,
            `Unknown tool: ${name}`
          );
      }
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
        logger.info(`Streamable HTTP endpoint: http://${transportOptions.host || '0.0.0.0'}:${port}/mcp`);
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
  
  private async handleIaCTool(name: string, args: any) {
    if (!this.planner || !this.engine || !this.stateStore) {
      throw new McpError(
        ErrorCode.InternalError,
        'IaC components not initialized'
      );
    }

    switch (name) {
      case 'iac_plan_deployment':
        return this.planDeployment(args);
      
      case 'iac_apply_deployment':
        return this.applyDeployment(args);
      
      case 'iac_destroy_deployment':
        return this.destroyDeployment(args);
      
      case 'iac_list_resource_types':
        return this.listResourceTypes(args);
      
      default:
        throw new McpError(
          ErrorCode.InvalidRequest,
          `Unknown IaC tool: ${name}`
        );
    }
  }
  
  private async planDeployment(args: any) {
    // Create resource instances
    const resources = args.resources.map((r: any) => 
      resourceRegistry.createResource(r.type, r.id, r.name, r.properties)
    );

    // Get current state
    const currentState = await this.stateStore!.getDeploymentState(args.name);
    const currentResourcesArray = currentState?.resources 
      ? Object.values(currentState.resources)
      : [];

    // Create plan
    const plan = await this.planner!.planDeployment(
      args.name,
      resources,
      currentResourcesArray
    );

    // Store plan for later execution
    await this.stateStore!.storePlan(plan);

    return {
      content: [{
        type: 'text',
        text: this.formatPlan(plan)
      }]
    };
  }

  private async applyDeployment(args: any) {
    // Retrieve plan
    const plan = await this.stateStore!.getPlan(args.planId);
    if (!plan) {
      throw new McpError(
        ErrorCode.InvalidRequest,
        `Plan not found: ${args.planId}`
      );
    }

    // Execute plan
    const result = await this.engine!.execute(plan, {
      dryRun: false,
      parallel: true,
      maxConcurrency: 5
    });

    // Update state
    if (result.success) {
      await this.stateStore!.updateDeploymentState(plan.name, result);
    }

    return {
      content: [{
        type: 'text',
        text: this.formatExecutionResult(result)
      }]
    };
  }

  private async destroyDeployment(args: any) {
    const deployment = await this.stateStore!.getDeploymentState(args.deploymentId);
    if (!deployment) {
      throw new McpError(
        ErrorCode.InvalidRequest,
        `Deployment not found: ${args.deploymentId}`
      );
    }

    // Create destruction plan
    const resourcesArray = Object.values(deployment.resources);
    const plan = await this.planner!.planDestruction(
      args.deploymentId,
      resourcesArray
    );

    // Execute destruction
    const result = await this.engine!.execute(plan, {
      dryRun: false,
      force: args.force
    });

    // Clean up state if successful
    if (result.success) {
      await this.stateStore!.deleteDeployment(args.deploymentId);
    }

    return {
      content: [{
        type: 'text',
        text: `Deployment ${args.deploymentId} destroyed successfully`
      }]
    };
  }

  private async listResourceTypes(args: any) {
    const types = resourceRegistry.listResourceTypes();
    const filtered = args.category 
      ? types.filter(t => t.startsWith(args.category))
      : types;
    
    return {
      content: [{
        type: 'text',
        text: filtered.join('\n')
      }]
    };
  }
  
  private formatPlan(plan: any): string {
    let output = `Deployment Plan: ${plan.name}\n`;
    output += `Plan ID: ${plan.id}\n\n`;
    
    output += `Summary:\n`;
    output += `  + Create: ${plan.summary.create}\n`;
    output += `  ~ Update: ${plan.summary.update}\n`;
    output += `  - Delete: ${plan.summary.delete}\n`;
    output += `  [REPLACE] Replace: ${plan.summary.replace}\n\n`;
    
    output += `Execution Waves:\n`;
    plan.executionWaves.forEach((wave: any) => {
      output += `\nWave ${wave.wave} (${wave.estimatedTime}s):\n`;
      wave.changes.forEach((change: any) => {
        const symbolMap: Record<string, string> = {
          create: '+',
          update: '~',
          delete: '-',
          replace: '[R]'
        };
        const symbol = symbolMap[change.type as keyof typeof symbolMap] || '?';
        output += `  ${symbol} ${change.resource.type} "${change.resource.name}"\n`;
      });
    });
    
    if (plan.risks && plan.risks.length > 0) {
      output += `\nRisks:\n`;
      plan.risks.forEach((risk: any) => {
        output += `  [${risk.severity.toUpperCase()}] ${risk.description}\n`;
      });
    }
    
    return output;
  }

  private formatExecutionResult(result: any): string {
    let output = `Execution ${result.success ? 'Successful' : 'Failed'}\n`;
    output += `Duration: ${(result.duration / 1000).toFixed(2)}s\n\n`;
    
    output += `Changes Applied:\n`;
    result.executedChanges.forEach((change: any) => {
      const status = change.status === 'success' ? '[OK]' : '[FAIL]';
      output += `  ${status} ${change.type} ${change.resourceId}\n`;
    });
    
    if (result.failedChanges?.length > 0) {
      output += `\nFailed Changes:\n`;
      result.failedChanges.forEach((failure: any) => {
        output += `  [FAIL] ${failure.resourceId}: ${failure.error}\n`;
      });
    }
    
    if (result.rollbackPerformed) {
      output += `\n[WARNING] Rollback was performed due to failures\n`;
    }
    
    return output;
  }
}

// Start the server
const server = new OPNSenseMCPServer();
server.start().catch(error => logger.error('Server startup failed:', error));
