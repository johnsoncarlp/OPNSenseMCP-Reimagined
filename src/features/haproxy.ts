// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: HAProxy (os-haproxy plugin).
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { HAProxyResource } from '../resources/services/haproxy/index.js';
import { defineFeature } from './define.js';

/** Servers have no health check switch in OPNsense, so say it was not saved. */
const checkNote = (args: Record<string, unknown>) => args.checkEnabled === undefined ? ''
  : '. checkEnabled was not saved: OPNsense switches health checks on per backend, not per server';

export default defineFeature({
  name: 'haproxy',
  title: 'HAProxy (os-haproxy plugin)',
  plugins: {
    'os-haproxy': '/haproxy/settings/get',
  },
  resources: ({ client }) => ({ haproxy: new HAProxyResource(client) }),
  tools: [
    {
      name: 'haproxy_service_control',
      description: 'Control HAProxy service (start, stop, restart, reload). reload applies the saved configuration without dropping connections',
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
      },
      writes: 'firewall',
      level: 'operate',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.action) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'action parameter is required'
          );
        }

        try {
          if (args.action === 'status') {
            const status = await res.haproxy.getServiceStatus();
            return {
              content: [{
                type: 'text',
                text: JSON.stringify(status, null, 2)
              }]
            };
          } else {
            const result = await res.haproxy.controlService(args.action as any);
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
      },
    },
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
            enum: ['roundrobin', 'leastconn', 'source', 'uri', 'hdr', 'random', 'first', 'static-rr'],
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
                verify: { type: 'string', enum: ['none', 'required'] },
                sslVerify: { type: 'boolean', description: 'Verify the server certificate when ssl is on (default: true). Set to false for a self-signed certificate, or give its CA in sslCA', default: true },
                sslSNI: { type: 'string', description: 'SNI host name to send' },
                sslCA: { type: 'string', description: 'CA to verify with: its name in System > Trust > Authorities, or its refid' },
                weight: { type: 'number' },
                backup: { type: 'boolean', description: 'Use only when the other servers are down' },
                enabled: { type: 'boolean' },
                checkEnabled: { type: 'boolean', description: 'Health checks' },
                checkInterval: { type: 'number' },
                maxConnections: { type: 'number' }
              },
              required: ['name', 'address', 'port']
            }
          },
          description: { type: 'string' }
        },
        required: ['name', 'mode', 'balance']
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.name || !args.mode || !args.balance) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'name, mode, and balance parameters are required'
          );
        }

        try {
          const result = await res.haproxy.createBackend({
            name: args.name as string,
            mode: args.mode as 'http' | 'tcp',
            balance: args.balance as any,
            // `verify` is the older spelling of sslVerify.
            servers: (args.servers as any[] || []).map(({ verify, ...server }) =>
              (verify === undefined || server.sslVerify !== undefined ? server : { ...server, sslVerify: verify === 'required' })),
            description: args.description as string
          });

          return {
            content: [{
              type: 'text',
              text: `Successfully created HAProxy backend ${args.name} with UUID: ${result.uuid}${checkNote({ checkEnabled: (args.servers as any[] | undefined)?.find(x => x.checkEnabled !== undefined)?.checkEnabled })}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'haproxy_backend_list',
      description: 'List all HAProxy backends',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res }) => {
        try {
          const backends = await res.haproxy.listBackends();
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
      },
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          await res.haproxy.deleteBackend(args.uuid as string);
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
      },
    },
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
          backend: { type: 'string', description: 'Default backend name or UUID' },
          acls: {
            type: 'array',
            description: 'Access control lists',
            items: {
              type: 'object',
              properties: {
                name: { type: 'string' },
                expression: { type: 'string', description: 'Expression type, as in haproxy_acl_create' },
                value: { type: 'string', description: 'Value to match' },
                negate: { type: 'boolean' },
                enabled: { type: 'boolean', description: 'Not saved: OPNsense cannot disable an ACL' }
              },
              required: ['name', 'expression', 'value']
            }
          },
          description: { type: 'string' }
        },
        required: ['name', 'bind', 'mode', 'backend']
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.name || !args.bind || !args.mode || !args.backend) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'name, bind, mode, and backend parameters are required'
          );
        }

        try {
          const result = await res.haproxy.createFrontend({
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
      },
    },
    {
      name: 'haproxy_frontend_list',
      description: 'List all HAProxy frontends',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res }) => {
        try {
          const frontends = await res.haproxy.listFrontends();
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
      },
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          await res.haproxy.deleteFrontend(args.uuid as string);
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
      },
    },
    {
      name: 'haproxy_certificate_list',
      description: 'List available certificates for HAProxy',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { minVersion: '24.7' },  // trust/cert
      handler: async ({ res }) => {
        try {
          const certificates = await res.haproxy.listCertificates();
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
      },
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
      },
      writes: 'firewall',
      requires: { minVersion: '24.7' },  // trust/cert
      handler: async ({ res, args }) => {
        if (!args || !args.name || !args.type) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'name and type parameters are required'
          );
        }

        try {
          const result = await res.haproxy.createCertificate({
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
      },
    },
    {
      name: 'haproxy_acl_create',
      description: 'Create an ACL (a condition), including SNI matching for TCP/SSL passthrough. It takes effect through actions that name it (haproxy_action_create, aclNames). For a condition not listed, use custom_acl with the full HAProxy condition as value.',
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.frontend || !args.name || !args.expression || !args.value) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'frontend, name, expression, and value parameters are required'
          );
        }

        try {
          const result = await res.haproxy.addACLToFrontend(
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
      },
    },
    {
      name: 'haproxy_action_create',
      description: 'Create an action (such as use_backend) and add it to the end of the list of a frontend. ACLs and backends can be given by name.',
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
          condition: { type: 'string', description: 'ACL condition string (e.g., "if acl_a and acl_b", "unless acl_a or acl_b"); aclNames wins over it' },
          aclNames: {
            type: 'array',
            items: { type: 'string' },
            description: 'Array of ACL names to link to this action'
          },
          operator: {
            type: 'string',
            enum: ['if', 'unless'],
            description: 'With aclNames: act if they match (OPNsense\'s default) or unless they do. Not needed with condition, which has its own word'
          },
          value: { type: 'string', description: 'As HAProxy writes it: "5s" for tcp-request_inspect-delay, "X-Name content" for add/set header, "scheme https code 301" for redirect, "txn.name expression" for set-var, a server name for use-server' }
        },
        required: ['frontend', 'type']
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.frontend || !args.type) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'frontend and type parameters are required'
          );
        }

        try {
          const result = await res.haproxy.addActionToFrontend(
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
      },
    },
    {
      name: 'haproxy_stats',
      description: 'Get HAProxy statistics',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res }) => {
        try {
          const stats = await res.haproxy.getStats();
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
      },
    },
    {
      name: 'haproxy_backend_health',
      description: 'Get the state of each server of a backend, as HAProxy reports it (up, down, maint, drain, no check)',
      inputSchema: {
        type: 'object',
        properties: {
          backend: { type: 'string', description: 'Backend name' }
        },
        required: ['backend']
      },
      writes: 'none',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.backend) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'backend parameter is required'
          );
        }

        try {
          const health = await res.haproxy.getBackendHealth(args.backend as string);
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
      },
    },
    {
      name: 'haproxy_backend_update',
      description: 'Update an existing HAProxy backend; only what is given changes',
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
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

          await res.haproxy.updateBackend(args.uuid as string, updates);
          return {
            content: [{
              type: 'text',
              text: `Successfully updated HAProxy backend ${args.uuid}`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
    {
      name: 'haproxy_backend_get',
      description: 'Get detailed information about a specific HAProxy backend by UUID',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Backend UUID' }
        },
        required: ['uuid']
      },
      writes: 'none',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          const backend = await res.haproxy.getBackend(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(backend, null, 2)
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InternalError, error.message);
        }
      },
    },
    {
      name: 'haproxy_frontend_update',
      description: 'Update an existing HAProxy frontend; only what is given changes',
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
          tcpInspectDelay: { type: 'number', description: 'Refused: OPNsense keeps this in an action, see haproxy_action_create type tcp-request_inspect-delay' }
        },
        required: ['uuid']
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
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

          await res.haproxy.updateFrontend(args.uuid as string, updates);
          return {
            content: [{
              type: 'text',
              text: `Successfully updated HAProxy frontend ${args.uuid}`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
    {
      name: 'haproxy_frontend_get',
      description: 'Get detailed information about a specific HAProxy frontend by UUID',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Frontend UUID' }
        },
        required: ['uuid']
      },
      writes: 'none',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          const frontend = await res.haproxy.getFrontend(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(frontend, null, 2)
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InternalError, error.message);
        }
      },
    },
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
          sslVerify: { type: 'boolean', description: 'Verify the server certificate when ssl is on (default: true). Set to false for a self-signed certificate, or give its CA in sslCA', default: true },
          sslSNI: { type: 'string', description: 'SNI hostname to send' },
          sslCA: { type: 'string', description: 'CA to verify with: its name in System > Trust > Authorities, or its refid' },
          weight: { type: 'number', description: 'Server weight (1-256)' },
          backup: { type: 'boolean', description: 'Mark as backup server' },
          enabled: { type: 'boolean', description: 'Enable/disable server' },
          checkEnabled: { type: 'boolean', description: 'Not saved: OPNsense switches health checks on per backend, not per server' },
          checkInterval: { type: 'number', description: 'Health check interval in ms' },
          maxConnections: { type: 'number', description: 'Maximum connections' }
        },
        required: ['backend', 'name', 'address', 'port']
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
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

          const result = await res.haproxy.addServerToBackend(
            args.backend as string,
            server as any
          );
          return {
            content: [{
              type: 'text',
              text: `Successfully added server "${args.name}" to backend ${args.backend} with UUID: ${result.uuid}${checkNote(args)}`
            }]
          };
        } catch (error: any) {
          const errorDetails = error.details ? `\nDetails: ${JSON.stringify(error.details)}` : '';
          throw new McpError(ErrorCode.InvalidRequest, `${error.message}${errorDetails}`);
        }
      },
    },
    {
      name: 'haproxy_server_update',
      description: 'Update an existing HAProxy server; only what is given changes',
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
          sslCA: { type: 'string', description: 'CA to verify with: its name in System > Trust > Authorities, or its refid; empty for none' },
          weight: { type: 'number', description: 'Server weight (1-256)' },
          backup: { type: 'boolean', description: 'Mark as backup server' },
          enabled: { type: 'boolean', description: 'Enable/disable server' },
          checkEnabled: { type: 'boolean', description: 'Not saved: OPNsense switches health checks on per backend, not per server' },
          maxConnections: { type: 'number', description: 'Maximum connections' }
        },
        required: ['uuid']
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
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
          if (args.sslCA !== undefined) updates.sslCA = args.sslCA;
          if (args.weight !== undefined) updates.weight = args.weight;
          if (args.backup !== undefined) updates.backup = args.backup;
          if (args.enabled !== undefined) updates.enabled = args.enabled;
          if (args.checkEnabled !== undefined) updates.checkEnabled = args.checkEnabled;
          if (args.maxConnections !== undefined) updates.maxConnections = args.maxConnections;

          await res.haproxy.updateServer(args.uuid as string, updates);
          // Servers made by 1.4.2 and earlier have the check stored as off, also without TLS.
          const unchecked = args.ssl === true && args.sslVerify === undefined && await res.haproxy.uncheckedTls(args.uuid as string).catch(() => false)
            ? '\nNote: the certificate of this server is not checked (sslVerify is off). Pass sslVerify: true to check it.' : '';
          return {
            content: [{
              type: 'text',
              text: `Successfully updated HAProxy server ${args.uuid}${checkNote(args)}${unchecked}`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          await res.haproxy.deleteServer(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: `Successfully deleted HAProxy server ${args.uuid}`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
    {
      name: 'haproxy_acl_update',
      description: 'Update an existing HAProxy ACL; only what is given changes. A new expression needs its value too',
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
          enabled: { type: 'boolean', description: 'Not saved: OPNsense cannot disable an ACL; it takes effect only through actions that name it' }
        },
        required: ['uuid']
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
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

          await res.haproxy.updateACL(args.uuid as string, updates);
          return {
            content: [{
              type: 'text',
              text: `Successfully updated HAProxy ACL ${args.uuid}${args.enabled === undefined ? '' : '. enabled was not saved: OPNsense cannot disable an ACL'}`
            }]
          };
        } catch (error: any) {
          const errorDetails = error.details ? `\nDetails: ${JSON.stringify(error.details)}` : '';
          throw new McpError(ErrorCode.InvalidRequest, `${error.message}${errorDetails}`);
        }
      },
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          await res.haproxy.deleteACL(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: `Successfully deleted HAProxy ACL ${args.uuid}`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
    {
      name: 'haproxy_action_update',
      description: 'Update an existing HAProxy action; only what is given changes. A new value needs the type too',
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
          condition: { type: 'string', description: 'ACL condition string (e.g., "if acl_a and acl_b"); without "if" or "unless" the action keeps the one it has' },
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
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

          await res.haproxy.updateAction(args.uuid as string, updates);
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
      },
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
      },
      writes: 'firewall',
      requires: { plugin: 'os-haproxy' },
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          await res.haproxy.deleteAction(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: `Successfully deleted HAProxy action ${args.uuid}`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
  ],
  mcpResources: [
    {
      uri: 'opnsense://haproxy/backends',
      name: 'HAProxy Backends',
      description: 'HAProxy backend configurations',
      read: ({ res }) => res.haproxy.listBackends(),
    },
    {
      uri: 'opnsense://haproxy/frontends',
      name: 'HAProxy Frontends',
      description: 'HAProxy frontend configurations',
      read: ({ res }) => res.haproxy.listFrontends(),
    },
    {
      uri: 'opnsense://haproxy/stats',
      name: 'HAProxy Statistics',
      description: 'HAProxy statistics and health status',
      read: ({ res }) => res.haproxy.getStats(),
    },
  ],
});
