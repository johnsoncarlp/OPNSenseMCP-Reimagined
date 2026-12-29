// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

import { OPNSenseAPIClient, OPNSenseAPIError, isDryRunResponse, DRY_RUN_UUID } from '../../../api/client.js';
import { aclMatchFields, actionFields, parseCondition } from './model.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const NO_CERTIFICATE = 'ssl needs at least one certificate (certificates: name, uuid or refid; see haproxy_certificate_list)';

/** Refuse anything but a UUID before it is put into an API path. */
function requireUuid(uuid: string): void {
  if (typeof uuid !== 'string' || !UUID_RE.test(uuid)) {
    throw new HAProxyError(`Not a UUID: ${JSON.stringify(uuid)}`, HAProxyErrorCode.MISSING_REQUIRED_FIELD, { field: 'uuid' });
  }
}


// ==================== Custom Error Types ====================

/**
 * Base error class for HAProxy-specific errors
 */
export class HAProxyError extends Error {
  constructor(
    message: string,
    public code: HAProxyErrorCode,
    public details?: Record<string, any>
  ) {
    super(message);
    this.name = 'HAProxyError';
  }
}

/**
 * Error codes for HAProxy operations
 */
export enum HAProxyErrorCode {
  // Validation errors
  INVALID_SERVER_ADDRESS = 'INVALID_SERVER_ADDRESS',
  INVALID_PORT_RANGE = 'INVALID_PORT_RANGE',
  INVALID_ACL_EXPRESSION = 'INVALID_ACL_EXPRESSION',
  INVALID_ACTION_TYPE = 'INVALID_ACTION_TYPE',
  MISSING_REQUIRED_FIELD = 'MISSING_REQUIRED_FIELD',

  // Operation errors
  BACKEND_NOT_FOUND = 'BACKEND_NOT_FOUND',
  FRONTEND_NOT_FOUND = 'FRONTEND_NOT_FOUND',
  SERVER_NOT_FOUND = 'SERVER_NOT_FOUND',
  ACL_NOT_FOUND = 'ACL_NOT_FOUND',
  ACTION_NOT_FOUND = 'ACTION_NOT_FOUND',

  // Service errors
  SERVICE_UNAVAILABLE = 'SERVICE_UNAVAILABLE',
  RECONFIGURE_FAILED = 'RECONFIGURE_FAILED',

  // API errors
  API_ERROR = 'API_ERROR',
  UNKNOWN_ERROR = 'UNKNOWN_ERROR'
}

// ==================== ACL Expression Types ====================

/**
 * All supported HAProxy ACL expression types in OPNsense
 * These map directly to the OPNsense HAProxy plugin options
 */
export const ACL_EXPRESSION_TYPES = {
  // SNI-based expressions (for TCP/SSL passthrough)
  'ssl_sni': 'SSL SNI exact match',
  'ssl_sni_end': 'SSL SNI ends with (suffix match)',
  'ssl_sni_beg': 'SSL SNI begins with (prefix match)',
  'ssl_sni_sub': 'SSL SNI contains (substring match)',
  'ssl_sni_reg': 'SSL SNI regex match',

  // Host-based expressions (for HTTP)
  'hdr_host': 'Host header exact match',
  'hdr_host_end': 'Host header ends with',
  'hdr_host_beg': 'Host header begins with',
  'hdr_host_sub': 'Host header contains',
  'hdr_host_reg': 'Host header regex match',

  // Path-based expressions
  'path': 'Path exact match',
  'path_beg': 'Path begins with',
  'path_end': 'Path ends with',
  'path_sub': 'Path contains',
  'path_reg': 'Path regex match',
  'path_dir': 'Path directory match',

  // URL-based expressions
  'url': 'URL exact match',
  'url_beg': 'URL begins with',
  'url_end': 'URL ends with',
  'url_sub': 'URL contains',
  'url_reg': 'URL regex match',

  // Source IP expressions
  'src': 'Source IP address',
  'src_port': 'Source port',
  'src_is_local': 'Source is local',

  // Custom expressions
  'custom_acl': 'Custom ACL expression (pass-through)',

  // HTTP method
  'method': 'HTTP method',

  // SSL/TLS
  'ssl_fc': 'SSL frontend connection',
  'ssl_fc_sni': 'SSL frontend SNI',
  'ssl_c_used': 'SSL client certificate used',
  'ssl_c_verify': 'SSL client certificate verify result',

  // Other common expressions
  'nbsrv': 'Number of available servers in backend',
  'connslots': 'Connection slots available',
  'queue': 'Queue size'
} as const;

export type ACLExpressionType = keyof typeof ACL_EXPRESSION_TYPES;

// ==================== Action Types ====================

/**
 * All supported HAProxy action types in OPNsense
 */
export const ACTION_TYPES = {
  // Backend selection
  'use_backend': 'Route to specified backend',

  // HTTP actions
  'redirect': 'HTTP redirect',
  'add_header': 'Add HTTP header',
  'set_header': 'Set/replace HTTP header',
  'del_header': 'Delete HTTP header',
  'replace_header': 'Replace header value with regex',
  'replace_value': 'Replace header value',

  // TCP actions (for SNI routing)
  'tcp-request_content_accept': 'Accept TCP connection',
  'tcp-request_content_reject': 'Reject TCP connection',
  'tcp-request_content_use-server': 'Use specific server',
  'tcp-request_inspect-delay': 'Set TCP inspect delay (required for SNI)',

  // Connection actions
  'http-request_deny': 'Deny HTTP request',
  'http-request_tarpit': 'Tarpit HTTP request',
  'http-request_auth': 'Require HTTP authentication',
  'http-request_set-var': 'Set variable',

  // Logging/tracking
  'http-request_capture': 'Capture request data',
  'http-request_track-sc': 'Track stick counter',

  // Response actions
  'http-response_add-header': 'Add response header',
  'http-response_set-header': 'Set response header',
  'http-response_del-header': 'Delete response header'
} as const;

export type ActionType = keyof typeof ACTION_TYPES;

// ==================== Service Status ====================

export interface HAProxyServiceStatus {
  enabled: boolean;
  running: boolean;
  pid?: number;
  uptime?: string;
  version?: string;
}

// ==================== Backend Management Types ====================

export interface HAProxyBackend {
  uuid?: string;
  name: string;
  mode: 'http' | 'tcp';
  balance: 'roundrobin' | 'leastconn' | 'source' | 'uri' | 'hdr' | 'random' | 'first' | 'static-rr';
  servers: HAProxyServer[];
  description?: string;
  enabled?: boolean;
  healthCheck?: {
    type: string;
    interval?: number;
    timeout?: number;
  };
}

export interface HAProxyServer {
  uuid?: string;
  name: string;
  address: string;
  port: number;
  ssl?: boolean;
  sslVerify?: boolean;  // Changed from 'none' | 'required' to boolean for clarity
  sslSNI?: string;      // SNI hostname to send
  sslCA?: string;       // CA to verify with: name or refid
  weight?: number;
  backup?: boolean;
  enabled?: boolean;
  checkEnabled?: boolean;
  checkInterval?: number;
  maxConnections?: number;
}

// ==================== Frontend Management Types ====================

export interface HAProxyFrontend {
  uuid?: string;
  name: string;
  bind: string;
  bindOptions?: {
    ssl?: boolean;
    certificates?: string[];
    alpn?: string[];           // ALPN protocols
    sslMinVersion?: string;    // Minimum SSL/TLS version
    sslMaxVersion?: string;    // Maximum SSL/TLS version
  };
  mode: 'http' | 'tcp';
  backend: string;
  acls?: HAProxyACL[];
  actions?: HAProxyAction[];
  description?: string;
  enabled?: boolean;
  tcpInspectDelay?: number;   // TCP inspect delay in ms (required for SNI routing)
}

export interface HAProxyACL {
  uuid?: string;
  name: string;
  expression: ACLExpressionType;  // Now typed to valid expression types
  value: string;                   // The value to match against
  negate?: boolean;               // Negate the ACL condition
  enabled?: boolean;
}

export interface HAProxyAction {
  uuid?: string;
  type: ActionType;               // Now typed to all valid action types
  backend?: string;               // For use_backend
  condition?: string;             // ACL condition (e.g., "if acl_name")
  aclNames?: string[];            // ACL names to use in condition
  value?: string;                 // Action-specific value
  operator?: 'if' | 'unless';     // Condition operator
  enabled?: boolean;
}

// Certificate Management Types
export interface HAProxyCertificate {
  uuid?: string;
  name: string;
  type: 'selfsigned' | 'import' | 'acme';
  cn?: string;
  san?: string[];
  certificate?: string;
  key?: string;
  ca?: string;
}

// Stats Types
export interface HAProxyStats {
  frontends: {
    [name: string]: {
      status: string;
      sessions: number;
      bytesIn: number;
      bytesOut: number;
      requestRate: number;
      errorRate: number;
    };
  };
  backends: {
    [name: string]: {
      status: string;
      activeServers: number;
      backupServers: number;
      sessions: number;
      queuedRequests: number;
      health: {
        [serverName: string]: {
          /** As HAProxy says it, in lower case: up, down, maint, drain, no check, up 1/3 */
          status: string;
          lastCheck: string;
          weight: number;
          checksFailed: number;
        };
      };
    };
  };
}

// ==================== Validation Helpers ====================

/**
 * Validate server address (IPv4, IPv6, or hostname)
 */
function validateServerAddress(address: string): boolean {
  // IPv4 pattern
  const ipv4Pattern = /^(\d{1,3}\.){3}\d{1,3}$/;
  // IPv6 pattern (simplified)
  const ipv6Pattern = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
  // Hostname pattern (RFC 1123)
  const hostnamePattern = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

  if (ipv4Pattern.test(address)) {
    // Validate each octet is 0-255
    const octets = address.split('.').map(Number);
    return octets.every(o => o >= 0 && o <= 255);
  }

  return ipv6Pattern.test(address) || hostnamePattern.test(address);
}

/**
 * Validate port number
 */
function validatePort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

/**
 * Validate ACL expression type
 */
function validateACLExpression(expression: string): expression is ACLExpressionType {
  return expression in ACL_EXPRESSION_TYPES;
}

/**
 * Validate action type
 */
function validateActionType(type: string): type is ActionType {
  return type in ACTION_TYPES;
}

/**
 * Normalize an OPNsense model field value to a plain string.
 *
 * OPNsense's MVC layer renders fields two different ways depending on
 * which API action returned them:
 *   - searchBase() (list/search endpoints, e.g. searchFrontends) returns
 *     plain scalar/CSV strings, e.g. bind: "1.2.3.4:443,5.6.7.8:443".
 *   - getBase() (single-item get endpoints, e.g. getFrontend/{uuid}) instead
 *     renders any OptionField / ModelRelationField / CertificateField / or
 *     other Multiple="Y" field as a full candidate map for building edit-form
 *     widgets: { "http": { "value": "HTTP...", "selected": 1 }, "ssl": {...} }
 *     - even for fields that are plain CSV lists (like bind) once Multiple=Y.
 * This collapses either shape down to the plain string a search-endpoint
 * response would have given, by taking the comma-joined keys with
 * selected=1 out of the candidate-map shape, and passing plain strings
 * through unchanged.
 */
function normalizeField(value: unknown): string {
  if (typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  if (value && typeof value === 'object') {
    const selectedKeys = Object.entries(value as Record<string, any>)
      .filter(([key, opt]) => key !== '' && opt && Number((opt as any).selected) === 1)
      .map(([key]) => key);
    return selectedKeys.join(',');
  }
  return '';
}

/**
 * Split an OPNsense CSV-style relation/list field ("uuid1,uuid2") into an
 * array of trimmed, non-empty tokens. Handles both the flat-string shape
 * (search endpoints) and the candidate-map shape (get endpoints) via
 * normalizeField(). Missing/empty values safely become [].
 */
function splitCsv(value: unknown): string[] {
  value = normalizeField(value);
  if (typeof value !== 'string' || value.trim() === '') {
    return [];
  }
  return value.split(',').map(v => v.trim()).filter(v => v.length > 0);
}

/**
 * Coerce an OPNsense stat/CSV numeric field (string, possibly missing/empty)
 * into a number, defaulting to 0.
 */
function toNumber(value: unknown): number {
  const n = typeof value === 'string' ? parseInt(value, 10) : Number(value);
  return Number.isFinite(n) ? n : 0;
}

/** Items of the os-haproxy model: the payload key, and the name in the endpoints. */
const KINDS = {
  server: { api: 'Server' }, backend: { api: 'Backend' }, frontend: { api: 'Frontend' }, acl: { api: 'Acl' }, action: { api: 'Action' },
} as const;
type Kind = keyof typeof KINDS;

function notSaved(kind: Kind, response: any): Error {
  const why = response?.validations ? `: ${JSON.stringify(response.validations)}` : '';
  return new Error(`OPNsense did not save the ${kind}${why}`);
}

/**
 * HAProxy Resource Manager for OPNsense
 */
export class HAProxyResource {
  constructor(private client: OPNSenseAPIClient) {}

  // ==================== Service Control Methods ====================

  async getServiceStatus(): Promise<HAProxyServiceStatus> {
    try {
      // /haproxy/service/status only reports whether the daemon is actually
      // running, as { status: "running" | "stopped" } (same
      // ServiceControllerBase shape used by every other OPNsense plugin,
      // e.g. Monit/ACME - it has no "enabled" field and no pid/uptime/
      // version). Whether the service is enabled in config lives on the
      // general settings model instead, so both must be fetched.
      const [statusResponse, settingsResponse] = await Promise.all([
        this.client.get('/haproxy/service/status'),
        this.client.get('/haproxy/settings/get')
      ]);
      return {
        enabled: normalizeField(settingsResponse?.haproxy?.general?.enabled) === '1',
        running: statusResponse?.status === 'running'
      };
    } catch (error) {
      if (error instanceof OPNSenseAPIError) {
        throw new HAProxyError(
          `Failed to get HAProxy service status: ${error.message}`,
          HAProxyErrorCode.SERVICE_UNAVAILABLE,
          { statusCode: error.statusCode, apiResponse: error.apiResponse }
        );
      }
      throw new HAProxyError(
        `Failed to get HAProxy service status: ${error}`,
        HAProxyErrorCode.UNKNOWN_ERROR
      );
    }
  }

  async controlService(action: 'start' | 'stop' | 'restart' | 'reload'): Promise<boolean> {
    // The plugin has no "reload" endpoint: reconfigure writes the saved
    // configuration and reloads HAProxy without dropping connections.
    if (action === 'reload') return this.reconfigure();
    try {
      // start, stop and restart answer { response: "OK" }, or the error text.
      const response = await this.client.post(`/haproxy/service/${action}`);
      if (isDryRunResponse(response) || response?.response === 'OK') return true;
      // Starting a service that already runs is refused; it does run, though.
      return action === 'start' && (await this.client.get('/haproxy/service/status'))?.status === 'running';
    } catch (error) {
      throw new Error(`Failed to ${action} HAProxy service: ${error}`);
    }
  }

  async reconfigure(): Promise<boolean> {
    try {
      const response = await this.client.post('/haproxy/service/reconfigure');
      return response?.status === 'ok' || isDryRunResponse(response);
    } catch (error) {
      throw new Error(`Failed to reconfigure HAProxy: ${error}`);
    }
  }

  // ==================== Saving ====================

  /** One item as its edit form, or null when the uuid is unknown. */
  private async item(kind: Kind, uuid: string): Promise<any> {
    return (await this.client.get(`/haproxy/settings/get${KINDS[kind].api}/${uuid}`))?.[kind] ?? null;
  }

  /**
   * Save the given fields of an existing item; the others keep their values.
   * OPNsense creates an item for a uuid it does not know, so look first.
   */
  private async saveItem(kind: Kind, uuid: string, fields: Record<string, string>, current?: any): Promise<void> {
    if (!(current ?? await this.item(kind, uuid))) throw new Error(`no ${kind} with uuid ${uuid}`);
    if (Object.keys(fields).length === 0) throw new Error('no field to change was given');
    const response = await this.client.post(`/haproxy/settings/set${KINDS[kind].api}/${uuid}`, { [kind]: fields });
    if (response?.result !== 'saved' && !isDryRunResponse(response)) throw notSaved(kind, response);
  }

  private async addItem(kind: Kind, fields: Record<string, string>): Promise<string> {
    const response = await this.client.post(`/haproxy/settings/add${KINDS[kind].api}`, { [kind]: fields });
    if (isDryRunResponse(response)) return DRY_RUN_UUID;
    if (!response?.uuid) throw notSaved(kind, response);
    return response.uuid;
  }

  /** Apply the saved configuration, and say so when HAProxy did not take it. */
  private async apply(): Promise<void> {
    if (!(await this.reconfigure())) {
      throw new Error('the change is saved, but HAProxy did not apply it; check its configuration');
    }
  }

  /**
   * Create an item and put it in its parent's list, which is where OPNsense
   * keeps the relation. Without the link it would never be used, so an item
   * that cannot be linked is removed again.
   */
  private async addLinked(kind: Kind, fields: Record<string, string>, parent: Kind, parentUuid: string, list: string): Promise<string> {
    const current = await this.item(parent, parentUuid);
    if (!current) throw new Error(`no ${parent} with uuid ${parentUuid}`);
    const uuid = await this.addItem(kind, fields);
    if (uuid === DRY_RUN_UUID) return uuid;
    try {
      await this.saveItem(parent, parentUuid, { [list]: [...splitCsv(current[list]), uuid].join(',') }, current);
    } catch (error) {
      await this.client.post(`/haproxy/settings/del${KINDS[kind].api}/${uuid}`).catch(() => undefined);
      throw new Error(`the ${kind} could not be linked to the ${parent}, so it was not kept: ${error}`);
    }
    return uuid;
  }

  /** Take an item out of the lists of its parents, so deleting it leaves no dead link. */
  private async unlink(uuid: string, parents: Array<[Kind, string]>): Promise<void> {
    for (const [parent, list] of parents) {
      const rows: any[] = (await this.client.get(`/haproxy/settings/search${KINDS[parent].api}s`))?.rows ?? [];
      for (const row of rows) {
        const current = await this.item(parent, row.uuid);
        const linked = splitCsv(current?.[list]);
        if (linked.includes(uuid)) {
          await this.saveItem(parent, row.uuid, { [list]: linked.filter(l => l !== uuid).join(',') }, current);
        }
      }
    }
  }

  /** The uuid of an item given by name or uuid. */
  private async resolve(kind: Kind, nameOrUuid: string): Promise<string> {
    if (UUID_RE.test(nameOrUuid)) return nameOrUuid;
    const rows: any[] = (await this.client.get(`/haproxy/settings/search${KINDS[kind].api}s`))?.rows ?? [];
    const found = rows.filter(row => row.name === nameOrUuid);
    if (found.length !== 1) throw new Error(`${found.length ? 'more than one' : 'no'} HAProxy ${kind} is named "${nameOrUuid}"`);
    return found[0].uuid;
  }

  /** Certificates are referenced by their refid; take that, a uuid or a name. */
  private async certificateRefs(wanted: string[]): Promise<string> {
    const rows: any[] = (await this.client.get('/trust/cert/search'))?.rows ?? [];
    return wanted.map(w => {
      const found = rows.filter(row => row.refid === w || row.uuid === w || row.descr === w);
      if (found.length !== 1) throw new Error(`${found.length ? 'more than one' : 'no'} certificate matches "${w}"`);
      return found[0].refid;
    }).join(',');
  }

  /** CAs are referenced by their refid too; take that or a name. The server form lists them, so no trust privilege is needed. */
  private async caRefs(wanted: string): Promise<string> {
    if (!wanted.trim()) return '';
    const options: Record<string, any> = (await this.client.get('/haproxy/settings/getServer'))?.server?.sslCA ?? {};
    const known = Object.entries(options).filter(([refid]) => refid).map(([refid, o]) => ({ refid, name: String(o?.value ?? o) }));
    const find = (w: string) => known.filter(ca => ca.refid === w || ca.name === w);
    // The whole text first: a name may have a comma in it.
    const names = find(wanted.trim()).length ? [wanted.trim()] : wanted.split(',').map(w => w.trim()).filter(Boolean);
    return names.map(w => {
      const found = find(w);
      if (found.length !== 1) {
        throw new Error(`${found.length ? 'more than one' : 'no'} CA matches "${w}"; CAs in System > Trust > Authorities: ${known.map(ca => `${ca.name} (${ca.refid})`).join(', ') || 'none'}`);
      }
      return found[0].refid;
    }).join(',');
  }

  /** Whether a server uses TLS without checking the certificate. */
  async uncheckedTls(uuid: string): Promise<boolean> {
    const server = await this.item('server', uuid);
    return !!server && normalizeField(server.ssl) === '1' && normalizeField(server.sslVerify) !== '1';
  }

  // Backend Management Methods
  async listBackends(): Promise<HAProxyBackend[]> {
    try {
      const { backend, server } = await this.items();
      return [...backend.values()].map(row => this.parseBackend(row, server));
    } catch (error) {
      throw new Error(`Failed to list HAProxy backends: ${error}`);
    }
  }

  async getBackend(uuid: string): Promise<HAProxyBackend | null> {
    requireUuid(uuid);
    try {
      const response = await this.client.get(`/haproxy/settings/getBackend/${uuid}`);
      if (!response.backend) {
        return null;
      }
      const { server } = await this.items();
      return this.parseBackend({ uuid, ...response.backend }, server);
    } catch (error) {
      throw new Error(`Failed to get HAProxy backend: ${error}`);
    }
  }

  async createBackend(backend: Omit<HAProxyBackend, 'uuid'>): Promise<{ uuid: string }> {
    try {
      // A server that cannot be saved, such as one with an unknown CA, must not leave a backend behind.
      for (const server of backend.servers ?? []) await this.serverFields(server);
      const uuid = await this.addItem('backend', { enabled: '1', healthCheckEnabled: '0', ...this.backendFields(backend) });
      if (uuid === DRY_RUN_UUID) return { uuid };
      for (const server of backend.servers ?? []) await this.addServerToBackend(uuid, server, false);
      await this.apply();
      return { uuid };
    } catch (error) {
      throw new Error(`Failed to create HAProxy backend: ${error}`);
    }
  }

  /** Change the given fields of a backend; the others keep their values. */
  async updateBackend(uuid: string, updates: Partial<HAProxyBackend>): Promise<boolean> {
    requireUuid(uuid);
    try {
      await this.saveItem('backend', uuid, this.backendFields(updates));
      await this.apply();
      return true;
    } catch (error) {
      throw new Error(`Failed to update HAProxy backend: ${error}`);
    }
  }

  async deleteBackend(uuid: string): Promise<boolean> {
    requireUuid(uuid);
    try {
      const response = await this.client.post(`/haproxy/settings/delBackend/${uuid}`);
      if (response.result !== 'deleted' && !isDryRunResponse(response)) {
        throw new Error('Failed to delete backend');
      }
      
      await this.apply();
      return true;
    } catch (error) {
      throw new Error(`Failed to delete HAProxy backend: ${error}`);
    }
  }

  // ==================== Server Management Methods ====================

  /**
   * Add a server to a backend with full validation
   */
  async addServerToBackend(backendUuid: string, server: Omit<HAProxyServer, 'uuid'>, apply = true): Promise<{ uuid: string }> {
    // Validate required fields
    if (!server.name || server.name.trim() === '') {
      throw new HAProxyError(
        'Server name is required',
        HAProxyErrorCode.MISSING_REQUIRED_FIELD,
        { field: 'name' }
      );
    }

    if (!server.address || server.address.trim() === '') {
      throw new HAProxyError(
        'Server address is required',
        HAProxyErrorCode.MISSING_REQUIRED_FIELD,
        { field: 'address' }
      );
    }

    // Validate server address format
    if (!validateServerAddress(server.address)) {
      throw new HAProxyError(
        `Invalid server address: ${server.address}. Must be a valid IPv4, IPv6, or hostname.`,
        HAProxyErrorCode.INVALID_SERVER_ADDRESS,
        { address: server.address }
      );
    }

    // Validate port range
    if (!validatePort(server.port)) {
      throw new HAProxyError(
        `Invalid port number: ${server.port}. Must be between 1 and 65535.`,
        HAProxyErrorCode.INVALID_PORT_RANGE,
        { port: server.port }
      );
    }

    try {
      requireUuid(backendUuid);
      const uuid = await this.addLinked('server',
        { ssl: '0', sslVerify: '1', weight: '1', mode: 'active', enabled: '1', ...await this.serverFields(server) },
        'backend', backendUuid, 'linkedServers');
      if (apply && uuid !== DRY_RUN_UUID) await this.apply();
      return { uuid };
    } catch (error) {
      if (error instanceof HAProxyError) {
        throw error;
      }
      if (error instanceof OPNSenseAPIError) {
        throw new HAProxyError(
          `Failed to add server to backend: ${error.message}`,
          HAProxyErrorCode.API_ERROR,
          { statusCode: error.statusCode, apiResponse: error.apiResponse }
        );
      }
      throw new HAProxyError(
        `Failed to add server to backend: ${error}`,
        HAProxyErrorCode.UNKNOWN_ERROR
      );
    }
  }

  /** Change the given fields of a server; the others keep their values. */
  async updateServer(uuid: string, updates: Partial<HAProxyServer>): Promise<boolean> {
    requireUuid(uuid);
    if (updates.address !== undefined && !validateServerAddress(updates.address)) {
      throw new HAProxyError(`Invalid server address: ${updates.address}. Must be a valid IPv4, IPv6, or hostname.`,
        HAProxyErrorCode.INVALID_SERVER_ADDRESS, { address: updates.address });
    }
    if (updates.port !== undefined && !validatePort(updates.port)) {
      throw new HAProxyError(`Invalid port number: ${updates.port}. Must be between 1 and 65535.`,
        HAProxyErrorCode.INVALID_PORT_RANGE, { port: updates.port });
    }
    try {
      const current = await this.item('server', uuid);
      if (!current) throw new Error(`no server with uuid ${uuid}`);

      const fields = await this.serverFields(updates);
      // "backup" and "disabled" share the mode field: backup: false must not
      // enable a disabled server, and enabled: true must.
      const mode = normalizeField(current.mode);
      if (updates.backup === false && mode !== 'backup') delete fields.mode;
      if (updates.enabled === true && mode === 'disabled' && !fields.mode) fields.mode = 'active';

      await this.saveItem('server', uuid, fields, current);
      await this.apply();
      return true;
    } catch (error) {
      throw new Error(`Failed to update HAProxy server: ${error}`);
    }
  }

  async deleteServer(uuid: string): Promise<boolean> {
    requireUuid(uuid);
    try {
      await this.unlink(uuid, [['backend', 'linkedServers']]);
      const response = await this.client.post(`/haproxy/settings/delServer/${uuid}`);
      if (response.result !== 'deleted' && !isDryRunResponse(response)) {
        throw new Error('Failed to delete server');
      }
      
      await this.apply();
      return true;
    } catch (error) {
      throw new Error(`Failed to delete HAProxy server: ${error}`);
    }
  }

  // Frontend Management Methods
  async listFrontends(): Promise<HAProxyFrontend[]> {
    try {
      const { frontend, action, acl } = await this.items();
      return [...frontend.values()].map(row => this.parseFrontend(row, action, acl));
    } catch (error) {
      throw new Error(`Failed to list HAProxy frontends: ${error}`);
    }
  }

  async getFrontend(uuid: string): Promise<HAProxyFrontend | null> {
    requireUuid(uuid);
    try {
      const response = await this.client.get(`/haproxy/settings/getFrontend/${uuid}`);
      if (!response.frontend) {
        return null;
      }
      const { action, acl } = await this.items();
      return this.parseFrontend({ uuid, ...response.frontend }, action, acl);
    } catch (error) {
      throw new Error(`Failed to get HAProxy frontend: ${error}`);
    }
  }

  async createFrontend(frontend: Omit<HAProxyFrontend, 'uuid'>): Promise<{ uuid: string }> {
    try {
      if (frontend.bindOptions?.ssl && !frontend.bindOptions.certificates?.length) throw new Error(NO_CERTIFICATE);
      const uuid = await this.addItem('frontend', { enabled: '1', ...await this.frontendFields(frontend) });
      if (uuid === DRY_RUN_UUID) return { uuid };
      for (const acl of frontend.acls ?? []) await this.addACLToFrontend(uuid, acl);
      for (const action of frontend.actions ?? []) await this.addActionToFrontend(uuid, action, false);
      await this.apply();
      return { uuid };
    } catch (error) {
      throw new Error(`Failed to create HAProxy frontend: ${error}`);
    }
  }

  /** Change the given fields of a frontend; the others keep their values. */
  async updateFrontend(uuid: string, updates: Partial<HAProxyFrontend>): Promise<boolean> {
    requireUuid(uuid);
    try {
      if (updates.bindOptions?.ssl && !updates.bindOptions.certificates?.length) {
        const now = await this.item('frontend', uuid);
        if (!normalizeField(now?.ssl_certificates) && !normalizeField(now?.ssl_default_certificate)) throw new Error(NO_CERTIFICATE);
      }
      await this.saveItem('frontend', uuid, await this.frontendFields(updates));
      await this.apply();
      return true;
    } catch (error) {
      throw new Error(`Failed to update HAProxy frontend: ${error}`);
    }
  }

  async deleteFrontend(uuid: string): Promise<boolean> {
    requireUuid(uuid);
    try {
      const response = await this.client.post(`/haproxy/settings/delFrontend/${uuid}`);
      if (response.result !== 'deleted' && !isDryRunResponse(response)) {
        throw new Error('Failed to delete frontend');
      }
      
      await this.apply();
      return true;
    } catch (error) {
      throw new Error(`Failed to delete HAProxy frontend: ${error}`);
    }
  }

  // ==================== ACL Management Methods ====================

  /**
   * Create an ACL, with validation. In OPNsense an ACL belongs to no frontend:
   * it takes effect through the actions that name it.
   * Supports all OPNsense HAProxy ACL expression types including SNI matching
   */
  async addACLToFrontend(_frontendUuid: string, acl: Omit<HAProxyACL, 'uuid'>): Promise<{ uuid: string }> {
    // Validate required fields
    if (!acl.name || acl.name.trim() === '') {
      throw new HAProxyError(
        'ACL name is required',
        HAProxyErrorCode.MISSING_REQUIRED_FIELD,
        { field: 'name' }
      );
    }

    if (!acl.expression) {
      throw new HAProxyError(
        'ACL expression type is required',
        HAProxyErrorCode.MISSING_REQUIRED_FIELD,
        { field: 'expression' }
      );
    }

    // Validate expression type
    if (!validateACLExpression(acl.expression)) {
      throw new HAProxyError(
        `Invalid ACL expression type: ${acl.expression}. Valid types are: ${Object.keys(ACL_EXPRESSION_TYPES).join(', ')}`,
        HAProxyErrorCode.INVALID_ACL_EXPRESSION,
        { expression: acl.expression, validTypes: Object.keys(ACL_EXPRESSION_TYPES) }
      );
    }

    if (!acl.value || acl.value.trim() === '') {
      throw new HAProxyError(
        'ACL value is required',
        HAProxyErrorCode.MISSING_REQUIRED_FIELD,
        { field: 'value' }
      );
    }

    try {
      const uuid = await this.addItem('acl', {
        name: acl.name, negate: acl.negate ? '1' : '0', ...aclMatchFields(acl.expression, acl.value)
      });
      return { uuid };
    } catch (error) {
      if (error instanceof HAProxyError) {
        throw error;
      }
      if (error instanceof OPNSenseAPIError) {
        throw new HAProxyError(
          `Failed to add ACL to frontend: ${error.message}`,
          HAProxyErrorCode.API_ERROR,
          { statusCode: error.statusCode, apiResponse: error.apiResponse }
        );
      }
      throw new HAProxyError(
        `Failed to add ACL to frontend: ${error}`,
        HAProxyErrorCode.UNKNOWN_ERROR
      );
    }
  }

  async updateACL(uuid: string, updates: Partial<HAProxyACL>): Promise<boolean> {
    requireUuid(uuid);
    // Validate expression type if provided
    if (updates.expression && !validateACLExpression(updates.expression)) {
      throw new HAProxyError(
        `Invalid ACL expression type: ${updates.expression}. Valid types are: ${Object.keys(ACL_EXPRESSION_TYPES).join(', ')}`,
        HAProxyErrorCode.INVALID_ACL_EXPRESSION,
        { expression: updates.expression, validTypes: Object.keys(ACL_EXPRESSION_TYPES) }
      );
    }

    try {
      const current = await this.item('acl', uuid);
      if (!current) throw new Error(`no acl with uuid ${uuid}`);
      const fields: Record<string, string> = {};
      if (updates.name !== undefined) fields.name = updates.name;
      if (updates.negate !== undefined) fields.negate = updates.negate ? '1' : '0';
      if (updates.expression !== undefined || updates.value !== undefined) {
        const now = this.mapAclRow({ uuid, ...current });
        // The value belongs to its expression: a new kind of match needs a new one.
        if (updates.value === undefined && updates.expression !== now.expression) {
          throw new Error('a new expression needs its value too');
        }
        Object.assign(fields, aclMatchFields(updates.expression ?? now.expression, updates.value ?? now.value));
        // A new port number keeps its comparison (greater than, ...); only a new condition starts with "equal".
        if (now.expression === 'src_port') delete fields.src_port_comparison;
      }
      await this.saveItem('acl', uuid, fields, current);
      await this.apply();
      return true;
    } catch (error) {
      if (error instanceof HAProxyError) {
        throw error;
      }
      if (error instanceof OPNSenseAPIError) {
        throw new HAProxyError(
          `Failed to update HAProxy ACL: ${error.message}`,
          HAProxyErrorCode.API_ERROR,
          { statusCode: error.statusCode, apiResponse: error.apiResponse }
        );
      }
      throw new HAProxyError(
        `Failed to update HAProxy ACL: ${error}`,
        HAProxyErrorCode.UNKNOWN_ERROR
      );
    }
  }

  async deleteACL(uuid: string): Promise<boolean> {
    requireUuid(uuid);
    try {
      const response = await this.client.post(`/haproxy/settings/delAcl/${uuid}`);
      if (response.result !== 'deleted' && !isDryRunResponse(response)) {
        throw new HAProxyError(
          'Failed to delete ACL',
          HAProxyErrorCode.API_ERROR,
          { response }
        );
      }

      await this.apply();
      return true;
    } catch (error) {
      if (error instanceof HAProxyError) {
        throw error;
      }
      if (error instanceof OPNSenseAPIError) {
        throw new HAProxyError(
          `Failed to delete HAProxy ACL: ${error.message}`,
          HAProxyErrorCode.API_ERROR,
          { statusCode: error.statusCode, apiResponse: error.apiResponse }
        );
      }
      throw new HAProxyError(
        `Failed to delete HAProxy ACL: ${error}`,
        HAProxyErrorCode.UNKNOWN_ERROR
      );
    }
  }

  // ==================== Action Management Methods ====================

  /**
   * Add an action to a frontend with validation
   * Supports all OPNsense HAProxy action types including tcp-request for SNI routing
   */
  async addActionToFrontend(frontendUuid: string, action: Omit<HAProxyAction, 'uuid'>, apply = true): Promise<{ uuid: string }> {
    // Validate required fields
    if (!action.type) {
      throw new HAProxyError(
        'Action type is required',
        HAProxyErrorCode.MISSING_REQUIRED_FIELD,
        { field: 'type' }
      );
    }

    // Validate action type
    if (!validateActionType(action.type)) {
      throw new HAProxyError(
        `Invalid action type: ${action.type}. Valid types are: ${Object.keys(ACTION_TYPES).join(', ')}`,
        HAProxyErrorCode.INVALID_ACTION_TYPE,
        { type: action.type, validTypes: Object.keys(ACTION_TYPES) }
      );
    }

    // Validate backend is provided for use_backend action
    if (action.type === 'use_backend' && !action.backend) {
      throw new HAProxyError(
        'Backend is required for use_backend action',
        HAProxyErrorCode.MISSING_REQUIRED_FIELD,
        { field: 'backend', actionType: action.type }
      );
    }

    // Validate value is provided for tcp-request_inspect-delay
    if (action.type === 'tcp-request_inspect-delay' && !action.value) {
      throw new HAProxyError(
        'Value (delay in ms) is required for tcp-request_inspect-delay action',
        HAProxyErrorCode.MISSING_REQUIRED_FIELD,
        { field: 'value', actionType: action.type }
      );
    }

    try {
      requireUuid(frontendUuid);
      const form = (await this.client.get('/haproxy/settings/getAction'))?.action ?? {};
      const label = action.backend ?? action.aclNames?.[0] ?? '';
      const fields = {
        // The model needs a name and refuses . , ; ^ [ ] { }
        name: `${action.type}${label && `-${label}`}`.replace(/[\t,;.^[\]{}]/g, '_').slice(0, 255),
        testType: 'if', operator: 'and',
        ...await this.actionModelFields(action, form)
      };
      const uuid = await this.addLinked('action', fields, 'frontend', frontendUuid, 'linkedActions');
      if (apply && uuid !== DRY_RUN_UUID) await this.apply();
      return { uuid };
    } catch (error) {
      if (error instanceof HAProxyError) {
        throw error;
      }
      if (error instanceof OPNSenseAPIError) {
        throw new HAProxyError(
          `Failed to add action to frontend: ${error.message}`,
          HAProxyErrorCode.API_ERROR,
          { statusCode: error.statusCode, apiResponse: error.apiResponse }
        );
      }
      throw new HAProxyError(
        `Failed to add action to frontend: ${error}`,
        HAProxyErrorCode.UNKNOWN_ERROR
      );
    }
  }

  async updateAction(uuid: string, updates: Partial<HAProxyAction>): Promise<boolean> {
    requireUuid(uuid);
    // Validate action type if provided
    if (updates.type && !validateActionType(updates.type)) {
      throw new HAProxyError(
        `Invalid action type: ${updates.type}. Valid types are: ${Object.keys(ACTION_TYPES).join(', ')}`,
        HAProxyErrorCode.INVALID_ACTION_TYPE,
        { type: updates.type, validTypes: Object.keys(ACTION_TYPES) }
      );
    }

    try {
      const current = await this.item('action', uuid);
      if (!current) throw new Error(`no action with uuid ${uuid}`);
      if (updates.value !== undefined && !updates.type) throw new Error('a new value needs the type of the action too');
      await this.saveItem('action', uuid, await this.actionModelFields(updates, current), current);
      await this.apply();
      return true;
    } catch (error) {
      if (error instanceof HAProxyError) {
        throw error;
      }
      if (error instanceof OPNSenseAPIError) {
        throw new HAProxyError(
          `Failed to update HAProxy action: ${error.message}`,
          HAProxyErrorCode.API_ERROR,
          { statusCode: error.statusCode, apiResponse: error.apiResponse }
        );
      }
      throw new HAProxyError(
        `Failed to update HAProxy action: ${error}`,
        HAProxyErrorCode.UNKNOWN_ERROR
      );
    }
  }

  async deleteAction(uuid: string): Promise<boolean> {
    requireUuid(uuid);
    try {
      await this.unlink(uuid, [['frontend', 'linkedActions'], ['backend', 'linkedActions']]);
      const response = await this.client.post(`/haproxy/settings/delAction/${uuid}`);
      if (response.result !== 'deleted' && !isDryRunResponse(response)) {
        throw new HAProxyError(
          'Failed to delete action',
          HAProxyErrorCode.API_ERROR,
          { response }
        );
      }

      await this.apply();
      return true;
    } catch (error) {
      if (error instanceof HAProxyError) {
        throw error;
      }
      if (error instanceof OPNSenseAPIError) {
        throw new HAProxyError(
          `Failed to delete HAProxy action: ${error.message}`,
          HAProxyErrorCode.API_ERROR,
          { statusCode: error.statusCode, apiResponse: error.apiResponse }
        );
      }
      throw new HAProxyError(
        `Failed to delete HAProxy action: ${error}`,
        HAProxyErrorCode.UNKNOWN_ERROR
      );
    }
  }

  // Certificate Management Methods
  /**
   * List certificates available for use in HAProxy (e.g. for
   * bindOptions.certificates / server sslCA).
   *
   * NOTE: The certificate manager was renamed to the "Trust" module in
   * current OPNsense (Trust\Cert model, OPNsense\Trust\Api\CertController).
   * The old System\Certificates controller and its
   * /system/certificates/searchCertificate endpoint no longer exist.
   */
  async listCertificates(): Promise<HAProxyCertificate[]> {
    try {
      const response = await this.client.get('/trust/cert/search');
      if (!response.rows || !Array.isArray(response.rows)) {
        return [];
      }
      return response.rows.map((row: any) => ({
        uuid: row.uuid,
        name: row.descr,
        type: (row.action === 'internal' ? 'selfsigned' : 'import') as HAProxyCertificate['type'],
        cn: row.commonname,
        san: row.altnames_dns ? splitCsv(row.altnames_dns) : []
      }));
    } catch (error) {
      throw new Error(`Failed to list certificates: ${error}`);
    }
  }

  /**
   * Create a certificate in the system trust store (System: Trust:
   * Certificates) via POST trust/cert/add (core 24.7+), for HAProxy to use.
   * - selfsigned: action 'internal' with an empty caref (blank = self-signed),
   *   RSA-2048/SHA-256 server certificate; SANs are newline-separated.
   * - import: PEM certificate and key in crt_payload / prv_payload.
   * ACME certificates are issued by the ACME client, not created here.
   */
  async createCertificate(cert: Omit<HAProxyCertificate, 'uuid'>): Promise<{ uuid: string }> {
    const payload = HAProxyResource.trustCertPayload(cert);
    const response = await this.client.post('/trust/cert/add', payload);
    if (response?.dryRun) return { uuid: 'dry-run' };
    if (response?.result !== 'saved' || !response.uuid) {
      throw new Error(`Failed to create certificate: ${JSON.stringify(response?.validations ?? response)}`);
    }
    return { uuid: response.uuid };
  }

  static trustCertPayload(cert: Omit<HAProxyCertificate, 'uuid'>): { cert: Record<string, string> } {
    if (cert.type === 'selfsigned') {
      return {
        cert: {
          descr: cert.name,
          action: 'internal',
          caref: '',
          key_type: '2048',
          digest: 'sha256',
          cert_type: 'server_cert',
          lifetime: '397',
          commonname: cert.cn || cert.name,
          altnames_dns: (cert.san ?? []).join('\n'),
        },
      };
    }
    if (cert.type === 'import') {
      if (!cert.certificate || !cert.key) {
        throw new Error('Importing a certificate needs both certificate and key (PEM)');
      }
      return { cert: { descr: cert.name, action: 'import', crt_payload: cert.certificate, prv_payload: cert.key } };
    }
    throw new Error(`Certificate type '${cert.type}' cannot be created here; ACME certificates are issued with the acme_* tools`);
  }

  // Stats Methods
  /**
   * NOTE: The old /haproxy/stats/show endpoint does not exist in current
   * os-haproxy. Live stats come from OPNsense\HAProxy\Api\StatisticsController
   * ::countersAction(), which shells out to "show stat" on the HAProxy admin
   * socket (via queryStats.php) and returns the raw CSV rows as a flat JSON
   * array (one row per frontend/backend/server, distinguished by pxname +
   * svname, NOT the {stats:{frontends:{},backends:{}}} shape this client
   * used to assume).
   */
  async getStats(): Promise<HAProxyStats> {
    try {
      const response = await this.client.get('/haproxy/statistics/counters');
      return this.parseStats(response);
    } catch (error) {
      throw new Error(`Failed to get HAProxy stats: ${error}`);
    }
  }

  async getBackendHealth(backendName: string): Promise<any> {
    const { backends } = await this.getStats();
    if (!Object.hasOwn(backends, backendName)) {
      const names = Object.keys(backends);
      throw new Error(`HAProxy runs no backend "${backendName}". ${names.length ? `It runs: ${names.join(', ')}.` : 'It reports no backends: it is off, or none is in use.'}`);
    }
    return backends[backendName].health;
  }

  // Helper Methods

  /**
   * ==================== Linked child record lookups ====================
   *
   * In the current os-haproxy data model, ACLs, Actions and Servers are NOT
   * nested inside the frontend/backend record returned by getFrontend /
   * getBackend / searchFrontends / searchBackends. They are entirely
   * separate top-level model collections (acls.acl, actions.action,
   * servers.server), each with its own searchAcls / searchActions /
   * searchServers endpoint. The relationship instead lives on the *parent*:
   *   - frontend.linkedActions  -> comma-separated action UUIDs
   *   - action.linkedAcls       -> comma-separated ACL UUIDs
   *   - backend.linkedServers   -> comma-separated server UUIDs
   * Previously this client never followed those links, so acls/actions/
   * servers/certificates always came back as [] even when fully configured.
   */

  /**
   * Every item of the plugin with all its fields, by kind and uuid. Not from the
   * search endpoints: those of os-haproxy on OPNsense 25.1 leave most fields out (#270).
   */
  private async items(): Promise<Record<Kind, Map<string, any>>> {
    const settings = (await this.client.get('/haproxy/settings/get'))?.haproxy;
    if (!settings) throw new Error('OPNsense returned no HAProxy settings');
    const of = (kind: Kind) => new Map(Object.entries<any>(settings[`${kind}s`]?.[kind] ?? {}).map(([uuid, item]) => [uuid, { uuid, ...item }]));
    return { server: of('server'), backend: of('backend'), frontend: of('frontend'), acl: of('acl'), action: of('action') };
  }

  /**
   * Map a raw acls.acl row to our HAProxyACL shape.
   * The ACL model has no single generic "value" field - each expression
   * type stores its match value in a field with the SAME name as the
   * expression (e.g. expression="hdr_sub" -> row.hdr_sub holds the value;
   * expression="ssl_sni" -> row.ssl_sni holds the value). The cust_hdr_*
   * expressions split the header name and match value across two fields.
   */
  private mapAclRow(row: any): HAProxyACL {
    const expression = normalizeField(row.expression);
    let value = '';
    const rawValue = expression ? row[expression] : undefined;
    if (typeof rawValue === 'string' && rawValue !== '') {
      value = rawValue;
    } else if (rawValue !== undefined) {
      value = normalizeField(rawValue);
    } else if (expression && expression.startsWith('cust_hdr')) {
      const headerName = normalizeField(row[`${expression}_name`]);
      const headerValue = normalizeField(row[expression]);
      value = headerName ? `${headerName}: ${headerValue}` : headerValue;
    }
    return {
      uuid: row.uuid,
      name: row.name,
      expression: expression as ACLExpressionType,
      value,
      negate: normalizeField(row.negate) === '1',
      // The live ACL model has no per-item enable flag; an ACL is "enabled"
      // whenever an action actually links to it.
      enabled: true
    };
  }

  /**
   * Map a raw actions.action row to our HAProxyAction shape.
   */
  private mapActionRow(row: any, aclsByUuid: Map<string, any>): HAProxyAction {
    const linkedAclUuids = splitCsv(row.linkedAcls);
    const aclNames = linkedAclUuids
      .map(uuid => aclsByUuid.get(uuid)?.name)
      .filter((name: any): name is string => Boolean(name));

    const testType = normalizeField(row.testType) || 'if';
    const operatorField = normalizeField(row.operator);
    const condition = aclNames.length > 0
      ? `${testType} ${aclNames.join(operatorField === 'or' ? ' or ' : ' and ')}`
      : undefined;

    const backend = normalizeField(row.use_backend);
    const type = normalizeField(row.type) || 'use_backend';

    return {
      uuid: row.uuid,
      type: type as ActionType,
      backend: backend || undefined,
      condition,
      aclNames,
      value: this.extractActionValue(row, type),
      operator: testType === 'unless' ? 'unless' : 'if',
      enabled: normalizeField(row.enabled) !== '0'
    };
  }

  /**
   * http-request/http-response/tcp-request/tcp-response/http-after-response
   * actions store their concrete sub-type in a "<type>_action" field
   * (dashes replaced with underscores) and a free-form parameter in the
   * matching "<type>_option" field, e.g. type=http-request ->
   * http_request_action / http_request_option.
   */
  private extractActionValue(row: any, type: string): string | undefined {
    const key = type.replace(/-/g, '_');
    const subType = normalizeField(row[`${key}_action`]);
    const option = normalizeField(row[`${key}_option`]);
    if (subType && option) return `${subType} ${option}`;
    if (subType) return subType;
    const useServer = normalizeField(row.use_server);
    if (useServer) return useServer;
    return undefined;
  }

  /**
   * Map a raw servers.server row to our HAProxyServer shape.
   */
  private mapServerRow(row: any): HAProxyServer {
    const port = normalizeField(row.port);
    const weight = normalizeField(row.weight);
    const checkInterval = normalizeField(row.checkInterval);
    const maxConnections = normalizeField(row.maxConnections);
    const mode = normalizeField(row.mode);

    return {
      uuid: row.uuid,
      name: row.name,
      address: row.address || '',
      port: port ? parseInt(port, 10) : 0,
      ssl: normalizeField(row.ssl) === '1',
      sslVerify: normalizeField(row.sslVerify) === '1',
      sslSNI: row.sslSNI || undefined,
      sslCA: normalizeField(row.sslCA) || undefined,
      weight: weight !== '' ? parseInt(weight, 10) : undefined,
      // The server model has no boolean "backup" flag; it's one of the
      // mode="active"|"backup"|"disabled" values.
      backup: mode === 'backup',
      enabled: mode !== 'disabled',
      checkEnabled: undefined,
      checkInterval: checkInterval ? (parseInt(checkInterval, 10) || undefined) : undefined,
      maxConnections: maxConnections ? parseInt(maxConnections, 10) : undefined
    };
  }

  private parseBackend(data: any, serversByUuid: Map<string, any>): HAProxyBackend {
    const servers = splitCsv(data.linkedServers)
      .map(uuid => serversByUuid.get(uuid))
      .filter(Boolean)
      .map((row: any) => this.mapServerRow(row));

    const healthCheckEnabled = normalizeField(data.healthCheckEnabled);
    const checkInterval = normalizeField(data.checkInterval);

    return {
      uuid: data.uuid,
      name: data.name,
      mode: (normalizeField(data.mode) || 'http') as HAProxyBackend['mode'],
      balance: (normalizeField(data.algorithm) || 'roundrobin') as HAProxyBackend['balance'],
      description: data.description,
      enabled: normalizeField(data.enabled) === '1',
      servers,
      healthCheck: healthCheckEnabled === '1' ? {
        type: normalizeField(data.healthCheck),
        interval: checkInterval ? (parseInt(checkInterval, 10) || undefined) : undefined,
        timeout: undefined
      } : undefined
    };
  }

  private parseFrontend(data: any, actionsByUuid: Map<string, any>, aclsByUuid: Map<string, any>): HAProxyFrontend {
    const linkedActionUuids = splitCsv(data.linkedActions);
    const actions = linkedActionUuids
      .map(uuid => actionsByUuid.get(uuid))
      .filter(Boolean)
      .map((row: any) => this.mapActionRow(row, aclsByUuid));

    // The frontend has no direct link to its ACLs - an ACL only becomes
    // "attached" to a frontend through one of the frontend's linked
    // actions referencing it via linkedAcls. Collect the union of those.
    const aclUuids = new Set<string>();
    for (const actionUuid of linkedActionUuids) {
      const action = actionsByUuid.get(actionUuid);
      if (action) {
        for (const aclUuid of splitCsv(action.linkedAcls)) {
          aclUuids.add(aclUuid);
        }
      }
    }
    const acls = Array.from(aclUuids)
      .map(uuid => aclsByUuid.get(uuid))
      .filter(Boolean)
      .map((row: any) => this.mapAclRow(row));

    return {
      uuid: data.uuid,
      name: data.name,
      bind: normalizeField(data.bind),
      mode: (normalizeField(data.mode) || 'http') as HAProxyFrontend['mode'],
      backend: normalizeField(data.defaultBackend),
      description: data.description,
      enabled: normalizeField(data.enabled) === '1',
      acls,
      actions,
      bindOptions: {
        // NOTE: the live model fields are ssl_enabled / ssl_certificates,
        // not ssl / certificates (which don't exist on the frontend model
        // and previously always evaluated to false/[]).
        ssl: normalizeField(data.ssl_enabled) === '1',
        certificates: splitCsv(data.ssl_certificates),
        alpn: splitCsv(data.advertised_protocols),
        sslMinVersion: normalizeField(data.ssl_minVersion) || undefined,
        sslMaxVersion: normalizeField(data.ssl_maxVersion) || undefined
      }
    };
  }

  /** The given backend fields under the names of the os-haproxy model. */
  private backendFields(backend: Partial<HAProxyBackend>): Record<string, string> {
    const fields: Record<string, string> = {};
    if (backend.name !== undefined) fields.name = backend.name;
    if (backend.mode !== undefined) fields.mode = backend.mode;
    if (backend.balance !== undefined) {
      if (backend.balance === 'hdr' || backend.balance === 'first') {
        throw new Error(`OPNsense has no "${backend.balance}" balancing; use roundrobin, static-rr, leastconn, source, uri or random`);
      }
      fields.algorithm = backend.balance;
    }
    if (backend.description !== undefined) fields.description = backend.description;
    if (backend.enabled !== undefined) fields.enabled = backend.enabled ? '1' : '0';
    return fields;
  }

  /**
   * The given server fields under the names of the os-haproxy model. OPNsense
   * ignores a field it does not know and still answers "saved", so every key
   * here must exist in the model. checkEnabled does not: health checks are
   * switched on per backend.
   */
  private async serverFields(server: Partial<HAProxyServer>): Promise<Record<string, string>> {
    const fields: Record<string, string> = {};
    const flag = (value: boolean) => (value ? '1' : '0');
    if (server.name !== undefined) fields.name = server.name;
    if (server.address !== undefined) fields.address = server.address;
    if (server.port !== undefined) fields.port = String(server.port);
    if (server.ssl !== undefined) fields.ssl = flag(server.ssl);
    if (server.sslVerify !== undefined) fields.sslVerify = flag(server.sslVerify);
    if (server.sslSNI !== undefined) fields.sslSNI = server.sslSNI;
    if (server.sslCA !== undefined) fields.sslCA = await this.caRefs(server.sslCA);
    if (server.weight !== undefined) fields.weight = String(server.weight);
    if (server.backup !== undefined) fields.mode = server.backup ? 'backup' : 'active';
    if (server.enabled !== undefined) fields.enabled = flag(server.enabled);
    if (server.checkInterval !== undefined) fields.checkInterval = String(server.checkInterval);
    if (server.maxConnections !== undefined) fields.maxConnections = String(server.maxConnections);
    return fields;
  }

  /** The given frontend fields under the names of the os-haproxy model. */
  private async frontendFields(frontend: Partial<HAProxyFrontend>): Promise<Record<string, string>> {
    if (frontend.tcpInspectDelay !== undefined) {
      throw new Error('OPNsense keeps the TCP inspect delay in an action: use haproxy_action_create with type tcp-request_inspect-delay');
    }
    const fields: Record<string, string> = {};
    if (frontend.name !== undefined) fields.name = frontend.name;
    if (frontend.bind !== undefined) fields.bind = frontend.bind;
    if (frontend.mode !== undefined) fields.mode = frontend.mode;
    if (frontend.backend !== undefined) fields.defaultBackend = frontend.backend && await this.resolve('backend', frontend.backend);
    if (frontend.description !== undefined) fields.description = frontend.description;
    if (frontend.enabled !== undefined) fields.enabled = frontend.enabled ? '1' : '0';
    const { ssl, certificates } = frontend.bindOptions ?? {};
    if (ssl !== undefined) fields.ssl_enabled = ssl ? '1' : '0';
    if (certificates?.length) fields.ssl_certificates = await this.certificateRefs(certificates);
    return fields;
  }

  /** The given action fields under the names of the model of this release; `form` is an action's edit form. */
  private async actionModelFields(action: Partial<HAProxyAction>, form: any): Promise<Record<string, string>> {
    const fields: Record<string, string> = {};
    if (action.enabled !== undefined) {
      if (!('enabled' in form)) throw new Error('on this OPNsense release an action cannot be disabled; delete it instead');
      fields.enabled = action.enabled ? '1' : '0';
    }
    if (action.type === 'use_backend') {
      fields.type = 'use_backend';
    } else if (action.type === 'tcp-request_content_use-server') {
      if (!action.value) throw new Error('Value (a server name or uuid) is required for tcp-request_content_use-server');
      Object.assign(fields, { type: 'use_server', use_server: await this.resolve('server', action.value) });
    } else if (action.type) {
      Object.assign(fields, actionFields(action.type, action.value, 'http_request_action' in form));
    }
    if (action.backend) fields.use_backend = await this.resolve('backend', action.backend);

    const condition = action.condition ? parseCondition(action.condition) : undefined;
    const names = action.aclNames ?? condition?.names;
    if (names) fields.linkedAcls = (await Promise.all(names.map(name => this.resolve('acl', name)))).join(',');
    if (condition) fields.operator = condition.join;
    // Two different words would store the opposite of one of them.
    if (condition?.test && action.operator && action.operator !== condition.test) {
      throw new Error(`operator "${action.operator}" contradicts the condition "${action.condition}": leave operator out`);
    }
    const test = condition?.test ?? action.operator;
    if (test) fields.testType = test;
    return fields;
  }

  /**
   * The live endpoint (/haproxy/statistics/counters) returns the raw HAProxy
   * "show stat" admin-socket output as a flat JSON array - one row per
   * proxy/server, distinguished by pxname (proxy name) + svname ("FRONTEND",
   * "BACKEND", or a server name) - NOT the {stats:{frontends:{},backends:{}}}
   * nested shape this method previously (and always vacuously) expected.
   */
  private parseStats(data: any): HAProxyStats {
    const stats: HAProxyStats = {
      frontends: {},
      backends: {}
    };

    const rows: any[] = Array.isArray(data) ? data : (Array.isArray(data?.rows) ? data.rows : []);

    for (const row of rows) {
      if (!row || !row.pxname || !row.svname) {
        continue;
      }

      if (row.svname === 'FRONTEND') {
        stats.frontends[row.pxname] = {
          status: row.status || 'unknown',
          sessions: toNumber(row.scur),
          bytesIn: toNumber(row.bin),
          bytesOut: toNumber(row.bout),
          requestRate: toNumber(row.req_rate),
          errorRate: toNumber(row.ereq)
        };
        continue;
      }

      // Ensure a backend entry exists regardless of row order (server rows
      // for a backend are emitted before its own BACKEND aggregate row).
      if (!stats.backends[row.pxname]) {
        stats.backends[row.pxname] = {
          status: 'unknown',
          activeServers: 0,
          backupServers: 0,
          sessions: 0,
          queuedRequests: 0,
          health: {}
        };
      }

      if (row.svname === 'BACKEND') {
        stats.backends[row.pxname] = {
          ...stats.backends[row.pxname],
          status: row.status || 'unknown',
          activeServers: toNumber(row.act),
          backupServers: toNumber(row.bck),
          sessions: toNumber(row.scur),
          queuedRequests: toNumber(row.qcur)
        };
      } else {
        // Individual server row.
        stats.backends[row.pxname].health[row.svname] = {
          status: String(row.status || 'unknown').toLowerCase(),
          lastCheck: row.check_status || '',
          weight: toNumber(row.weight),
          checksFailed: toNumber(row.chkfail)
        };
      }
    }

    return stats;
  }
}