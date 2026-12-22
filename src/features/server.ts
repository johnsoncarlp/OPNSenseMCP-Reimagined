// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Connection: configure, test_connection.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { OPNSenseAPIClient } from '../api/client.js';
import { isProbeDeniedByPrivilege } from '../utils/connection-probe.js';
import { logger } from '../utils/logger.js';
import { ConfigSchema, formatHostUrl, getSafetyConfig } from '../config.js';
import type { ToolContext } from './context.js';
import { defineFeature } from './define.js';

/** Which role and safety mode apply, for clients that hide the server's log. */
function accessStatus(ctx: ToolContext): { role: string; mode: string } {
  const { readOnly, dryRun } = getSafetyConfig();
  return {
    role: ctx.access?.role ?? 'none set: every feature is open. From 2.0.0 on, a server without a role (OPNSENSE_ROLE) will only read',
    mode: readOnly ? 'read-only' : dryRun ? 'dry-run' : 'normal',
  };
}

/**
 * Whether the key works. A 403 on core/firmware/info means it authenticated but
 * lacks "System: Firmware", which a least-privilege key leaves out on purpose
 * (#232): that is a success, with the version read the way version gating does.
 */
async function connectionStatus(client: OPNSenseAPIClient): Promise<Record<string, unknown>> {
  const status = await client.testConnection();
  if (!isProbeDeniedByPrivilege(status)) return status;
  const version = await client.detectVersion().catch(() => null);
  return {
    success: true,
    ...(version ? { version } : {}),
    note: 'The key cannot read firmware information: core/firmware/info needs "System: Firmware", which also allows updates and reboots, so a limited key is better without it.'
      + (version ? '' : ' The version could not be read either ("Lobby: Dashboard" allows it), so every tool is listed.'),
  };
}

/** With two keys: whether each one works. Never the keys themselves. */
async function keyStatus({ clients }: ToolContext): Promise<{ keys?: Record<string, string> }> {
  if (!clients) return {};
  if (clients.writeKeyUnused) return { keys: { read: 'used for everything', write: 'not used, because nothing may be changed' } };
  if (clients.read === clients.write) return {};
  const state = async (client: OPNSenseAPIClient) => {
    const test = await client.testConnection();
    return test.success || isProbeDeniedByPrivilege(test) ? 'works' : `does not work: ${test.error}`;
  };
  return { keys: { read: await state(clients.read), write: await state(clients.write) } };
}

export default defineFeature({
  name: 'server',
  title: 'Server',
  resources: () => ({}),
  tools: [
    {
      name: 'configure',
      description: 'Configure OPNsense connection',
      inputSchema: {
        type: 'object',
        properties: {
          host: { type: 'string', description: 'OPNsense hostname or IP, optionally with port; https:// is assumed unless a URL is given' },
          apiKey: { type: 'string', description: 'API key' },
          apiSecret: { type: 'string', description: 'API secret' },
          verifySsl: { type: 'boolean', description: 'Verify SSL certificate', default: true },
          clientCertPath: { type: 'string', description: 'Client certificate file (PEM), with clientKeyPath, if the web GUI asks for one' },
          clientKeyPath: { type: 'string', description: 'Key file of the client certificate' },
          clientCertPfxPath: { type: 'string', description: 'Client certificate and key as one PKCS#12 file, instead of the two above' },
          clientCertPassphrase: { type: 'string', description: 'Passphrase of the client key or PKCS#12 file' }
        },
        required: ['host', 'apiKey', 'apiSecret']
      },
      writes: 'local',
      level: 'admin',
      connect: false,
      handler: async ({ ctx, args }) => {
        if (!args) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'Configuration parameters are required'
          );
        }

        try {
          // The schema asks for a hostname or IP; add https:// the way the
          // environment path does, so a bare host is not rejected as a URL.
          const configArgs = typeof args.host === 'string' ? { ...args, host: formatHostUrl(args.host) } : args;
          const config = { ...ConfigSchema.parse(configArgs), caPath: process.env.OPNSENSE_CA_PATH, ...getSafetyConfig() };
          if (config.readOnly) {
            logger.warn('OPNsense client (re)configured in READ-ONLY mode (OPNSENSE_READ_ONLY=true) — mutating calls will be rejected.');
          } else if (config.dryRun) {
            logger.warn('OPNsense client (re)configured in DRY-RUN mode (OPNSENSE_DRY_RUN=true) — mutating calls will be simulated.');
          }
          return await ctx.connectExclusively(async () => {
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
              await ctx.adoptClient(client, test.version);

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
          });
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            `Configuration failed: ${error.message}`
          );
        }
      },
    },
    {
      name: 'test_connection',
      description: 'Test API connection and authentication',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      handler: async ({ ctx }) => {
        const status = await connectionStatus(ctx.client!);
        const keys = await keyStatus(ctx);
        return {
          content: [{
            type: 'text',
            text: JSON.stringify({ ...status, ...accessStatus(ctx), ...keys }, null, 2)
          }]
        };
      },
    },
  ],
  mcpResources: [
    {
      uri: 'opnsense://status',
      name: 'Connection Status',
      description: 'OPNsense connection status',
      read: async ({ ctx }) => ({ ...await connectionStatus(ctx.client!), ...accessStatus(ctx) }),
    },
  ],
});
