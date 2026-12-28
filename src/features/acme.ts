// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: ACME certificates (os-acme-client plugin).
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { AcmeClientResource } from '../resources/services/acme/client.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'acme',
  title: 'ACME (os-acme-client plugin)',
  plugins: {
    'os-acme-client': '/acmeclient/settings/get',
  },
  resources: ({ client }) => ({ acme: new AcmeClientResource(client) }),
  tools: [
    {
      name: 'acme_get_settings',
      description: 'Get full ACME/Let\'s Encrypt configuration — certificates, accounts, validations, automation actions',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { plugin: 'os-acme-client' },
      handler: async ({ res }) => {
        try {
          const overview = await res.acme.getOverview();
          return {
            content: [{ type: 'text', text: JSON.stringify(overview, null, 2) }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InternalError, `Failed to get ACME settings: ${error.message}`);
        }
      },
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-acme-client' },
      handler: async ({ res, args }) => {
        if (!args?.uuid) {
          throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
        }
        try {
          await res.acme.updateCertificate(args.uuid as string, {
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
      },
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
      },
      writes: 'firewall',
      level: 'operate',
      requires: { plugin: 'os-acme-client' },
      handler: async ({ res, args }) => {
        if (!args?.uuid) {
          throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
        }
        try {
          const result = await res.acme.renewCertificate(args.uuid as string);
          return {
            content: [{ type: 'text', text: `Certificate renewal triggered. Status: ${result.status}` }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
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
      },
      writes: 'firewall',
      level: 'operate',
      requires: { plugin: 'os-acme-client' },
      handler: async ({ res, args }) => {
        if (!args?.uuid) {
          throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
        }
        try {
          const result = await res.acme.signCertificate(args.uuid as string);
          return {
            content: [{ type: 'text', text: `Certificate signing triggered. Status: ${result.status}` }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-acme-client' },
      handler: async ({ res, args }) => {
        if (!args?.uuid) {
          throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
        }
        try {
          const result = await res.acme.revokeCertificate(args.uuid as string);
          return {
            content: [{ type: 'text', text: `Certificate revocation triggered. Status: ${result.status}` }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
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
            description: 'Action type: configd_restart_haproxy, configd_restart_gui, configd_restart_nginx, configd_reload_caddy or acme_unifi. Uploads, SSH and generic commands need settings only the web interface takes'
          },
          enabled: { type: 'boolean', description: 'Enable the action (default: true)', default: true },
          description: { type: 'string', description: 'Action description' }
        },
        required: ['name', 'type']
      },
      writes: 'firewall',
      requires: { plugin: 'os-acme-client' },
      handler: async ({ res, args }) => {
        if (!args?.name || !args?.type) {
          throw new McpError(ErrorCode.InvalidRequest, 'name and type are required');
        }
        try {
          const result = await res.acme.addAction({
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
      },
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-acme-client' },
      handler: async ({ res, args }) => {
        if (!args?.uuid) {
          throw new McpError(ErrorCode.InvalidRequest, 'uuid is required');
        }
        try {
          await res.acme.deleteAction(args.uuid as string);
          return {
            content: [{ type: 'text', text: `ACME action ${args.uuid} deleted` }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
  ],
});
