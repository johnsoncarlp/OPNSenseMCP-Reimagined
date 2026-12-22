#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// OPNsense MCP server: tool definitions and handlers, over stdio, SSE or Streamable HTTP.
// First: settings from OPNSENSE_MCP_CONFIG, before anything reads them (#239).
import './load-config-file.js';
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
import { OPNSenseAPIClient, readOnlyTool } from './api/client.js';
import { scrubSecrets } from './utils/scrub-secrets.js';
import { MacroRecorder } from './macro/index.js';
import SSHExecutor, { sshConfigured } from './resources/ssh/executor.js';
import { ConfigSchema, formatHostUrl, getSafetyConfig } from './config.js';
import { FEATURES, FIREWALL_WRITE_TOOLS, MCP_RESOURCES, PLUGIN_PROBES, TOOLS, TOOLS_BY_NAME, TOOL_GATES } from './features/index.js';
import type { ToolContext } from './features/context.js';
import { buildFeatureResources, type FeatureResources } from './features/registry.js';
import type { Feature, ToolLevel } from './features/define.js';
import { loadAccess, type Access } from './roles.js';
import type { RegisteredTool } from './features/registry.js';

/**
 * Tools that change the firewall, used to hide them from ListTools and
 * hard-block them in CallTool when OPNSENSE_READ_ONLY=true. Each tool declares
 * what it changes (`writes`, src/features/define.ts).
 */
const WRITE_TOOL_NAMES = FIREWALL_WRITE_TOOLS;

const ROLES_DOC = 'https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/blob/main/docs/ROLES.md';

class OPNSenseMCPServer implements ToolContext {
  private server: Server;
  // Members without `private` are what tool handlers use: ToolContext in
  // src/features/context.ts.
  client: OPNSenseAPIClient | null = null;
  clients: ToolContext['clients'] = null;
  private lastInitError: string | null = null;
  // The initialize() in progress, shared by concurrent first calls so they
  // do not each build a client, resources and SSH executor.
  private initInFlight: Promise<boolean> | null = null;
  // The last connection attempt queued by connectExclusively(), settled or not.
  private connecting: Promise<unknown> = Promise.resolve();
  // Connected firewall's version, used to hide/block tools whose API is newer
  // than the firewall. null = unknown, which gates nothing.
  private firmwareVersion: OpnsenseVersion | null = null;
  // Installed state of the plugins some tools need (see PLUGIN_PROBES).
  private pluginStates: Record<string, PluginState> = {};
  // SSH settings come from the OPNSENSE_SSH_* environment only and `configure`
  // does not change them, so one executor serves every client. null when SSH
  // is not configured (OPNSENSE_SSH_HOST plus a key or password).
  private sshExecutor: SSHExecutor | null = null;
  // Every feature's resources, built for each of `clients`.
  private featureResources: Record<'read' | 'write', FeatureResources> | null = null;

  constructor(readonly access: Access | null) {
    this.server = this.createMcpServer();
  }

  /** Why the role does not permit this tool, or null. test_connection is open to every role: it says which one is active. */
  private roleBlocker(tool: RegisteredTool): string | null {
    const { name } = tool.definition;
    if (!this.access || name === 'test_connection') return null;
    return this.access.refusal(`Tool '${name}'`, tool.feature.name, tool.level);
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
          host: formatHostUrl(process.env.OPNSENSE_HOST),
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
      await this.adoptClient(client, connectionTest.version, await this.connectReadKey(config));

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

      return true;
    } catch (error) {
      this.lastInitError = error instanceof Error ? error.message : 'Unknown error';
      logger.error('Failed to initialize OPNsense MCP server:', this.lastInitError);
      return false;
    }
  }

  /**
   * Make `client` the connected firewall. The env start-up path and the
   * `configure` tool both call this, so no feature is left without resources
   * or still bound to a previously configured firewall.
   */
  async adoptClient(client: OPNSenseAPIClient, version?: string, readClient: OPNSenseAPIClient = client): Promise<void> {
    const { access } = this;
    // Where nothing may be changed, the write key is not used at all.
    const write = getSafetyConfig().readOnly || (access && !access.changesAnything) ? readClient : client;
    const { firmwareVersion, pluginStates } = await this.probeFirewall(readClient, version);

    const recorder = new MacroRecorder(write, process.env.MACRO_STORAGE_PATH, readClient);
    for (const c of new Set([write, readClient])) c.setRecorder((call) => recorder.recordAPICall(call));
    if (readClient !== write) {
      readClient.setWriteCheck((method, path) => `${method} ${path} changes something, and this tool uses the read key.`);
    }
    write.setWriteCheck(access && ((method, path) => access.writeRefusal(method, path)));
    this.sshExecutor ??= sshConfigured() ? new SSHExecutor() : null;
    // Together, with no await in between: the client, its resources and what
    // gates the tools always describe the same firewall.
    const env = { ssh: this.sshExecutor, recorder };
    const writing = buildFeatureResources(FEATURES, { client: write, ...env });
    this.featureResources = { write: writing, read: readClient === write ? writing : buildFeatureResources(FEATURES, { client: readClient, ...env }) };
    this.firmwareVersion = firmwareVersion;
    this.pluginStates = pluginStates;
    this.client = write;
    this.clients = { read: readClient, write, writeKeyUnused: write !== client };
    this.lastInitError = null;
  }

  /**
   * Run a connection attempt after any other has finished, so the one asked
   * for last is the one that stays.
   */
  connectExclusively<T>(attempt: () => Promise<T>): Promise<T> {
    const result = this.connecting.then(attempt);
    this.connecting = result.catch(() => undefined);
    return result;
  }

  resourcesOf(feature: Feature): unknown {
    return this.featureResources?.write.get(feature) ?? null;
  }

  /** This server as a read sees it: every request goes out with the read key. */
  private readonly reading: ToolContext = ((server: OPNSenseMCPServer): ToolContext => ({
    get access() { return server.access; },
    get client() { return server.clients?.read ?? null; },
    get clients() { return server.clients; },
    ensureInitialized: () => server.ensureInitialized(),
    adoptClient: (...args) => server.adoptClient(...args),
    connectExclusively: attempt => server.connectExclusively(attempt),
    resourcesOf: feature => server.featureResources?.read.get(feature) ?? null,
    writeDone: message => server.writeDone(message),
  }))(this);

  /**
   * The client for OPNSENSE_READ_API_KEY, tested, or undefined when there is
   * one key. A second key that is incomplete or refused is an error: going on
   * with one key would send reads with more rights than was meant.
   */
  private async connectReadKey(config: ConstructorParameters<typeof OPNSenseAPIClient>[0]): Promise<OPNSenseAPIClient | undefined> {
    const { OPNSENSE_READ_API_KEY: apiKey, OPNSENSE_READ_API_SECRET: apiSecret } = process.env;
    if (!apiKey && !apiSecret) return undefined;
    if (!apiKey || !apiSecret) throw new Error('OPNSENSE_READ_API_KEY and OPNSENSE_READ_API_SECRET go together, and only one is set');
    const client = new OPNSenseAPIClient({ ...config, apiKey, apiSecret, keyName: 'OPNSENSE_READ_API_KEY' });
    const test = await client.testConnection();
    if (!test.success && !isProbeDeniedByPrivilege(test)) throw new Error(`The read key (OPNSENSE_READ_API_KEY) does not work: ${test.error}`);
    logger.info('Reads use the read key (OPNSENSE_READ_API_KEY), changes the other one');
    return client;
  }

  /** What gates the tools: the firewall's version (null if unknown) and which plugins it has. */
  private async probeFirewall(client: OPNSenseAPIClient, known?: string): Promise<{
    firmwareVersion: OpnsenseVersion | null; pluginStates: Record<string, PluginState>;
  }> {
    const firmwareVersion = parseOpnsenseVersion(await client.detectVersion(known));
    if (firmwareVersion) {
      logger.info(`OPNsense version ${firmwareVersion.raw}: tools needing a newer release are hidden`);
    } else {
      logger.warn('Could not determine the OPNsense version; version-gated tools stay available');
    }
    const pluginStates: Record<string, PluginState> = {};
    for (const plugin of pluginsToProbe(firmwareVersion, TOOL_GATES)) {
      pluginStates[plugin] = await client.probeEndpoint(PLUGIN_PROBES[plugin]);
    }
    const absent = Object.entries(pluginStates).filter(([, s]) => s === 'absent').map(([p]) => p);
    if (absent.length) {
      logger.info(`Plugins not installed: ${absent.join(', ')}; their tools are hidden`);
    }
    return { firmwareVersion, pluginStates };
  }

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
      // It waits for a `configure` in progress, and uses that connection if
      // it worked.
      this.initInFlight ??= this.connectExclusively(async () => this.client !== null || this.initialize()).finally(() => { this.initInFlight = null; });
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
      // Every tool, feature by feature, without the features that are off.
      const allTools = TOOLS
        .filter(t => !t.feature.disabled?.() && !this.roleBlocker(t))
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
      const tools = filterTools(safeTools, { version: this.firmwareVersion, plugins: this.pluginStates, ssh: sshConfigured() }, TOOL_GATES);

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

    // Resources: what each feature offers to read (mcpResources)
    server.setRequestHandler(ListResourcesRequestSchema, async () => ({
      resources: [...MCP_RESOURCES.values()]
        .filter(r => !r.feature.disabled?.() && !this.resourceBlocker(r))
        .map(({ uri, name, description }) => ({ uri, name, description, mimeType: 'application/json' }))
    }));
    server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
      const uri = request.params.uri;
      const resource = MCP_RESOURCES.get(uri);
      if (!resource) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          `Unknown resource: ${uri}`
        );
      }
      const disabled = resource.feature.disabled?.();
      if (disabled) {
        throw new McpError(ErrorCode.InvalidRequest, disabled);
      }
      const refused = this.resourceBlocker(resource);
      if (refused) throw new McpError(ErrorCode.InvalidRequest, refused);
      await this.ensureInitialized();
      // A resource only reads: the same verb gate and secret scrubbing as a read tool.
      const data = await readOnlyTool.run({ tool: `resource ${uri}` },
        () => resource.read({ res: this.reading.resourcesOf(resource.feature), ctx: this.reading }));
      return {
        contents: [{
          uri,
          mimeType: 'application/json',
          text: JSON.stringify(scrubSecrets(data), null, 2)
        }]
      };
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
      const versionBlocker = toolBlocker(name, { version: this.firmwareVersion, plugins: this.pluginStates, ssh: sshConfigured() }, TOOL_GATES);
      if (versionBlocker) {
        throw new McpError(ErrorCode.InvalidRequest, versionBlocker);
      }

      const tool = TOOLS_BY_NAME.get(name);
      if (!tool) {
        throw new McpError(
          ErrorCode.MethodNotFound,
          `Unknown tool: ${name}`
        );
      }
      const disabled = tool.feature.disabled?.() ?? this.roleBlocker(tool);
      if (disabled) {
        throw new McpError(ErrorCode.InvalidRequest, disabled);
      }

      // The handler is in src/features/<area>.ts; the server passes itself
      // as its context (ToolContext, src/features/context.ts).
      return tool.handler(tool.key === 'read' ? this.reading : this, args);
    })()));
  }

  /** The same for an opnsense:// resource. opnsense://status answers what test_connection does. */
  private resourceBlocker({ uri, level = 'read', feature }: { uri: string; level?: ToolLevel; feature: Feature }): string | null {
    if (!this.access || uri === 'opnsense://status') return null;
    return this.access.refusal(`Resource ${uri}`, feature.name, level);
  }

  async start() {
    if (this.access) {
      logger.info(`Role: ${this.access.role}`);
    } else {
      const { readOnly, dryRun } = getSafetyConfig();
      const mode = readOnly ? 'read-only' : dryRun ? 'dry-run' : 'full';
      logger.warn(`No role is set (OPNSENSE_ROLE), so clients have ${mode} access to every feature. ` +
        `From 2.0.0 on, a server without a role will only read. Set one now, e.g. OPNSENSE_ROLE=viewer or OPNSENSE_ROLE=admin: ${ROLES_DOC}`);
    }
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
}

// Start the server
let access: Access | null = null;
try {
  access = loadAccess(process.env, FEATURES.map(f => f.name));
} catch (error) {
  // Never fall back to full access.
  logger.error(`The server did not start: ${(error as Error).message}. See ${ROLES_DOC}`);
  process.exit(1);
}
const server = new OPNSenseMCPServer(access);
server.start().catch(error => logger.error('Server startup failed:', error));
