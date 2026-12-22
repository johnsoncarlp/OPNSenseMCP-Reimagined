// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Consolidated OPNsense API Client with enhanced error handling and full functionality
import { scrubSecrets } from '../utils/scrub-secrets.js';
import axios, { AxiosInstance, AxiosError } from 'axios';
import { AsyncLocalStorage } from 'node:async_hooks';
import https from 'https';
import fs from 'fs';
import { APICall } from '../macro/types.js';
import { logger } from '../utils/logger.js';

/**
 * Custom error class for OPNsense API errors
 */
/**
 * Whether a response means "no such endpoint". Releases up to 24.x answer an
 * unknown controller or action with HTTP 400 and a message like
 * "controller OPNsense\\Firewall\\Api\\DNatController not found"; later ones
 * answer 404. Both count, so plugin probes and API-family checks work on both.
 */
export function isMissingEndpoint(response: { status: number; data?: any }): boolean {
  if (response.status === 404) return true;
  const msg = typeof response.data?.message === 'string' ? response.data.message : '';
  return response.status === 400 && /\b(controller|action) \S+ not found\b/i.test(msg);
}

const SECRET_KEY = /pass|secret|key|token|private|prv|pem|payload|cert|crt|psk|auth|content/i;

/**
 * Dotted key paths of a request payload, without values, for logs that may
 * be kept (stderr, LOG_FILE). E.g. { rule: { description, interface } } ->
 * ['rule.description', 'rule.interface'].
 */
export function payloadKeys(data: unknown, prefix = '', depth = 0, out: string[] = []): string[] {
  if (data === null || typeof data !== 'object' || Array.isArray(data) || depth > 3) {
    if (prefix) out.push(prefix);
    return out;
  }
  const entries = Object.entries(data as Record<string, unknown>);
  if (entries.length === 0 && prefix) out.push(prefix);
  for (const [k, v] of entries) {
    if (out.length >= 50) break;
    payloadKeys(v, prefix ? `${prefix}.${k}` : k, depth + 1, out);
  }
  return out;
}

/** The payload with values of secret-looking keys (password, key, cert, ...) replaced. */
export function redactPayload(data: unknown): unknown {
  if (Array.isArray(data)) return data.map(redactPayload);
  if (data === null || typeof data !== 'object') return data;
  return Object.fromEntries(Object.entries(data as Record<string, unknown>).map(([k, v]) =>
    [k, SECRET_KEY.test(k) && (v === null || typeof v !== 'object') ? '[redacted]' : redactPayload(v)]));
}

/**
 * Privileges that a read-only user from create-api-user.mjs leaves out, because
 * they allow more than reading. A 403 on these paths names the privilege.
 */
const RO = 'A read-only user from create-api-user.mjs leaves it out, because it also allows ';
const LEFT_OUT_OF_READ_ONLY: Array<{ prefix: string; name: string; why: string }> = [
  ...['/firewall/alias_util/'].map(prefix => ({ prefix, name: 'Diagnostics: PF Table IP addresses',
    why: `${RO}saving alias contents before OPNsense 26.7.1, despite "Deny config write"; from 26.7.1 on it keeps it.` })),
  ...['/wireguard/general/', '/wireguard/server/', '/wireguard/client/'].map(prefix => ({ prefix, name: 'VPN: WireGuard: Configuration',
    why: `${RO}reading the WireGuard private keys.` })),
  { prefix: '/trust/cert/', name: 'System: Trust: Certificates', why: `${RO}reading certificate private keys.` },
  { prefix: '/acmeclient/', name: 'Services: ACME Client', why: `${RO}reading ACME account keys and DNS provider credentials.` },
  { prefix: '/core/backup/', name: 'Diagnostics: Configuration History',
    why: 'It also allows downloading the whole configuration with its secrets, so create-api-user.mjs adds it only with --config-history.' },
  { prefix: '/core/firmware/', name: 'System: Firmware', why: `${RO}updating and rebooting the firewall, despite "Deny config write".` },
  { prefix: '/core/snapshots/', name: 'System: Snapshots', why: `${RO}creating and activating boot environments, despite "Deny config write".` },
  { prefix: '/core/service/', name: 'Status: Services', why: `${RO}stopping any service, despite "Deny config write". Starting and stopping services is for the operator role.` },
  { prefix: '/openvpn/service/', name: 'Status: OpenVPN', why: `${RO}ending sessions and stopping OpenVPN, despite "Deny config write".` },
  { prefix: '/ipsec/sessions/', name: 'Status: IPsec', why: `${RO}connecting and disconnecting tunnels, despite "Deny config write".` },
  ...['/diagnostics/firewall/query_states', '/diagnostics/firewall/kill_states', '/diagnostics/firewall/del_state', '/diagnostics/firewall/flush_states', '/diagnostics/firewall/flush_sources']
    .map(prefix => ({ prefix, name: 'Diagnostics: Show States', why: `${RO}dropping firewall states, despite "Deny config write".` })),
  { prefix: '/dhcpv4/leases/', name: 'Services: ISC DHCPv4: Leases', why: `${RO}deleting leases, despite "Deny config write".` },
  { prefix: '/monit/', name: 'Services: Monit', why: `${RO}reading the mail server and Monit passwords.` },
  ...[['/firewall/filter/', 'Firewall: Rules'], ['/firewall/source_nat/', 'Firewall: NAT: Source NAT'], ['/firewall/one_to_one/', 'Firewall: NAT: 1:1'], ['/firewall/npt/', 'Firewall: NAT: NPTv6'], ['/firewall/d_nat/', 'Firewall: NAT: Destination NAT']]
    .map(([prefix, name]) => ({ prefix, name, why: `${RO}rolling back the stored rules before OPNsense 26.1.11 and applying pending rule changes on 26.7, despite "Deny config write"; it keeps it on 26.1.11 and later 26.1 releases.` })),
  { prefix: '/kea/', name: 'Services: DHCP: Kea(v4)', why: `${RO}stopping Kea, despite "Deny config write", and from OPNsense 26.1.5 on reading the DDNS key secret.` },
  { prefix: '/unbound/', name: 'Services: Unbound', why: `${RO}stopping Unbound, despite "Deny config write" (and before 26.7.1 saving the blocklist). "Status: DNS Overview" is left out too: it resets the statistics.` },
  { prefix: '/dnsmasq/', name: 'Services: Dnsmasq DNS/DHCP: Settings', why: `${RO}stopping Dnsmasq, despite "Deny config write".` },
  { prefix: '/hostdiscovery/', name: 'Interfaces: Hostwatch', why: `${RO}stopping host discovery, despite "Deny config write".` },
  { prefix: '/wireguard/service/', name: 'VPN: WireGuard: Status', why: `${RO}stopping WireGuard, despite "Deny config write".` },
  { prefix: '/haproxy/', name: 'Services: HAProxy', why: `${RO}stopping HAProxy, despite "Deny config write", and reading its user passwords.` },
  { prefix: '/interfaces/overview/', name: 'Status: Interfaces', why: `${RO}reconfiguring an interface, despite "Deny config write".` },
  { prefix: '/interfaces/vlan_settings/', name: 'Interfaces: VLAN', why: `${RO}applying the VLAN settings again, despite "Deny config write".` },
  { prefix: '/firewall/group/', name: 'Firewall: Groups', why: `${RO}applying the interface groups again, despite "Deny config write".` },
  { prefix: '/routing/settings/', name: 'System: Gateways', why: `${RO}applying the gateway settings again, despite "Deny config write".` },
  { prefix: '/routing/group_settings/', name: 'System: Gateway Groups', why: `${RO}applying the gateway groups again, despite "Deny config write".` },
  { prefix: '/diagnostics/systemhealth/', name: 'Diagnostics: System Health', why: `${RO}deleting the recorded history, despite "Deny config write".` },
  { prefix: '/diagnostics/ping/', name: 'Diagnostics: Ping', why: `${RO}running ping jobs from the firewall.` },
  { prefix: '/diagnostics/traceroute/', name: 'Diagnostics: Traceroute', why: `${RO}running traceroute from the firewall.` },
  { prefix: '/diagnostics/portprobe/', name: 'Diagnostics: Test Port', why: `${RO}opening test connections from the firewall.` },
  { prefix: '/diagnostics/packet_capture/', name: 'Diagnostics: Packet Capture', why: `${RO}capturing traffic, contents included.` },
  { prefix: '/diagnostics/log/', name: 'Diagnostics: Logs (the one for this log)', why: `${RO}clearing the log before OPNsense 26.7.10, despite "Deny config write"; from 26.7.10 on it keeps it.` },
  ...['/firewall/alias/get', '/firewall/alias/search_item', '/firewall/alias/searchItem', '/firewall/alias/list_categories', '/firewall/alias/list_countries',
    '/firewall/alias/list_network_aliases', '/firewall/alias/list_user_groups', '/firewall/alias/export'].map(prefix => ({ prefix, name: 'Firewall: Aliases',
    why: `${RO}reading the user names and passwords of URL table aliases and the GeoIP download key.` })),
  { prefix: '/interfaces/assignment/', name: 'Interfaces: Assign network ports', why: `${RO}applying pending interface assignments before OPNsense 26.7.5, despite "Deny config write"; from 26.7.5 on it keeps it.` },
  { prefix: '/routes/gateway/status', name: 'System: Gateways', why: `${RO}applying the gateway settings again, despite "Deny config write".` },
  { prefix: '/core/system/status', name: 'System: Status', why: `${RO}dismissing alerts before OPNsense 26.7.9, despite "Deny config write"; from 26.7.9 on it keeps it.` },
];

function privilegeFor(path: string): { name: string; why: string } | undefined {
  return LEFT_OUT_OF_READ_ONLY.find(p => path.startsWith(p.prefix));
}

/**
 * The POSTs that only read (#238), found in OPNsense's source for 25.1, 25.7,
 * 26.1 and 26.7. Every other read goes out as GET. Log files
 * (diagnostics/log/<module>/<name>) are the fifth; isPostRead() matches them
 * by shape, because the module and log name vary.
 */
export const POST_READS: ReadonlyArray<{ route: string; why: string }> = [
  { route: 'diagnostics/firewall/querystates', why: 'FirewallController::queryStatesAction lists states; it answers only a POST (isPost) and kills nothing.' },
  { route: 'firewall/aliasutil/findreferences', why: 'AliasUtilController::findReferencesAction looks up which aliases hold an address; it reads the address from POST only.' },
  { route: 'ipsec/sessions/searchphase2', why: 'SessionsController::searchPhase2Action lists the child SAs of the tunnel whose id it reads from POST only.' },
  { route: 'unbound/diagnostics/testblocklist', why: 'DiagnosticsController::testBlocklistAction asks Unbound whether a domain is blocked; it answers only a POST and saves nothing.' },
];

/** The tool a request is made for, when that tool only reads (#238). Set by the tool registry. */
export const readOnlyTool = new AsyncLocalStorage<{ tool: string }>();

export class OPNSenseAPIError extends Error {
  constructor(
    message: string,
    public statusCode: number,
    public apiResponse?: any
  ) {
    super(message);
    this.name = 'OPNSenseAPIError';
  }
}

/** Placeholder uuid a create returns in dry-run mode, where nothing was created. */
export const DRY_RUN_UUID = '(dry run: nothing created)';

/**
 * Whether a write's response is the simulated one dry-run mode returns
 * instead of sending the request. Resources check it before treating a
 * missing `uuid` or `result: 'saved'` as a failure.
 */
export function isDryRunResponse(res: unknown): boolean {
  return !!res && typeof res === 'object' && (res as { dryRun?: unknown }).dryRun === true;
}

/**
 * OPNsense API Client with comprehensive functionality and error handling
 */
export class OPNSenseAPIClient {
  private axios: AxiosInstance;
  private debugMode: boolean;
  private dryRun: boolean;
  private readOnly: boolean;
  private recorder?: (call: Omit<APICall, 'id' | 'timestamp'>) => void;
  private writeCheck: ((method: string, path: string) => string | null) | null = null;

  constructor(private config: {
    host: string;
    apiKey: string;
    apiSecret: string;
    verifySsl?: boolean;
    debugMode?: boolean;
    timeout?: number;
    clientCertPath?: string;
    clientKeyPath?: string;
    clientCertPfxPath?: string;
    clientCertPassphrase?: string;
    /** PEM file with the CA (or the self-signed certificate) the firewall's web GUI certificate chains to. */
    caPath?: string;
    /** Named in a refusal, for the second key: OPNSENSE_READ_API_KEY (#234). */
    keyName?: string;
    /**
     * When true, POST/PUT/DELETE requests are not sent to the router.
     * Instead the intended request is logged and a synthetic success
     * response (`{ dryRun: true, ... }`) is returned. GET requests are
     * unaffected since they cannot mutate router state.
     */
    dryRun?: boolean;
    /**
     * When true, POST/PUT/DELETE requests are rejected before any network
     * call is made. Stricter than dryRun: nothing is simulated, the caller
     * just gets an OPNSenseAPIError. GET requests are unaffected.
     */
    readOnly?: boolean;
  }) {
    this.debugMode = config.debugMode || false;
    this.dryRun = config.dryRun || false;
    this.readOnly = config.readOnly || false;

    // Optional mTLS client certificate, for OPNsense instances that require
    // client-cert auth on top of (or instead of) the API key/secret.
    const httpsAgentOptions: https.AgentOptions = {
      rejectUnauthorized: this.config.verifySsl !== false
    };
    if (this.config.caPath) {
      httpsAgentOptions.ca = fs.readFileSync(this.config.caPath);
    }
    if (/^http:\/\//i.test(this.config.host)) {
      logger.warn('OPNSENSE_HOST uses http://: the API key and secret are sent unencrypted. Use https://.');
    } else if (this.config.verifySsl === false) {
      logger.warn('TLS certificate verification is off (OPNSENSE_VERIFY_SSL=false or verifySsl: false): anyone on the network path can impersonate the firewall and read the API key and secret. Set OPNSENSE_CA_PATH instead.');
    }
    if (this.config.clientCertPfxPath) {
      httpsAgentOptions.pfx = fs.readFileSync(this.config.clientCertPfxPath);
      if (this.config.clientCertPassphrase) {
        httpsAgentOptions.passphrase = this.config.clientCertPassphrase;
      }
    } else if (this.config.clientCertPath && this.config.clientKeyPath) {
      httpsAgentOptions.cert = fs.readFileSync(this.config.clientCertPath);
      httpsAgentOptions.key = fs.readFileSync(this.config.clientKeyPath);
      if (this.config.clientCertPassphrase) {
        httpsAgentOptions.passphrase = this.config.clientCertPassphrase;
      }
    }

    // Create axios instance with proper configuration
    this.axios = axios.create({
      baseURL: `${this.config.host}/api`,
      auth: {
        username: this.config.apiKey,
        password: this.config.apiSecret
      },
      httpsAgent: new https.Agent(httpsAgentOptions),
      timeout: this.config.timeout || 30000,
      // The OPNsense API never redirects. Following one would resend the
      // Basic-auth key and secret to wherever the redirect points.
      maxRedirects: 0,
      // Don't set default headers - we'll add them per request type
      validateStatus: () => true // Handle all status codes
    });

    // Add request interceptor for debugging
    this.axios.interceptors.request.use(
      (config) => {
        if (this.debugMode) {
          logger.debug('[API Request]', {
            method: config.method?.toUpperCase(),
            url: config.url,
            headers: config.headers,
            data: config.data
          });
        }
        return config;
      },
      (error) => {
        if (this.debugMode) {
          logger.error('[API Request Error]', error);
        }
        return Promise.reject(error);
      }
    );

    // Add response interceptor for debugging and error handling
    this.axios.interceptors.response.use(
      (response) => {
        if (this.debugMode) {
          logger.debug('[API Response]', {
            status: response.status,
            statusText: response.statusText,
            data: response.data
          });
        }
        return response;
      },
      (error: AxiosError) => {
        if (this.debugMode) {
          logger.error('[API Response Error]', {
            status: error.response?.status,
            statusText: error.response?.statusText,
            data: error.response?.data
          });
        }
        return Promise.reject(error);
      }
    );
  }

  /**
   * Extract error message from various API response formats
   */
  /**
   * The message for a non-2xx response. A redirect gets its own: the client
   * does not follow redirects (they would resend the API credentials), so say
   * where the firewall pointed and what to configure instead.
   */
  private errorMessageFor(response: { status: number; statusText?: string; headers?: any; data?: any }, path = ''): string {
    if (response.status === 403) {
      const needed = privilegeFor(path);
      if (needed) {
        const key = this.config.keyName ? ` (refused for the read key, ${this.config.keyName}; reads are never retried with the other key)` : '';
        return `Forbidden: the API user lacks the privilege "${needed.name}". ${needed.why}${key}`;
      }
    }
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers?.location ?? response.headers?.Location;
      const target = typeof location === 'string' && location ? ` to ${location}` : '';
      return `OPNsense answered HTTP ${response.status} (redirect${target}). The client does not follow redirects, ` +
        'because that would resend the API key and secret. Set the host to the URL the firewall redirects to ' +
        '(usually https:// instead of http://, or the web GUI port).';
    }
    const message = this.extractErrorMessage(response.data) || `API error: ${response.status} ${response.statusText}`;
    // With two keys, say which one was refused: a refused read is never retried with the other (#234).
    return response.status === 403 && this.config.keyName
      ? `${message} (refused for the read key, ${this.config.keyName}: its OPNsense user lacks the privilege for this call, and reads are never retried with the other key)`
      : message;
  }

  private extractErrorMessage(data: any): string | null {
    if (typeof data === 'string') {
      return data;
    }
    if (data?.message) {
      return data.message;
    }
    if (data?.errorMessage) {
      return data.errorMessage;
    }
    if (data?.validations) {
      if (typeof data.validations === 'string') {
        return data.validations;
      }
      if (typeof data.validations === 'object') {
        return Object.entries(data.validations)
          .map(([key, value]) => `${key}: ${value}`)
          .join(', ');
      }
    }
    return null;
  }

  /**
   * Set a recorder function to capture API calls
   */
  setRecorder(recorder: (call: Omit<APICall, 'id' | 'timestamp'>) => void): void {
    this.recorder = recorder;
  }

  /**
   * The role's check on requests that change something: answers why one is
   * refused, or null. The server sets it before any tool gets the client.
   */
  setWriteCheck(check: ((method: string, path: string) => string | null) | null): void {
    this.writeCheck = check;
  }

  /**
   * Whether this client is running in dry-run mode (mutations simulated, not sent).
   */
  isDryRun(): boolean {
    return this.dryRun;
  }

  /**
   * Whether this client is running in read-only mode (mutations rejected outright).
   */
  isReadOnly(): boolean {
    return this.readOnly;
  }

  /**
   * Refuse a path the HTTP layer would rewrite into another endpoint: dot
   * segments (`..` is collapsed by URL parsing, so `/a/b/../../x` reaches
   * `/x`), their percent-encoded forms, encoded or back slashes, fragments,
   * whitespace and control characters. Every request checks this first, so
   * an id argument can never reach a different endpoint than the one its
   * tool calls, and the safety-mode checks always see the real endpoint.
   */
  static assertSafePath(path: string): void {
    const pathPart = String(path).split('?')[0];
    const bad =
      /[\\#\s]/.test(pathPart) ||
      [...pathPart].some(ch => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f) ||
      /%(2e|2f|5c|00)/i.test(pathPart) ||
      pathPart.split('/').some(seg => seg === '.' || seg === '..');
    if (bad) {
      throw new OPNSenseAPIError(`Refused API path ${JSON.stringify(path)}: it contains a dot segment, an encoded or back slash, or other characters not allowed in an endpoint path.`, 400);
    }
  }

  /**
   * Whether a POST only reads (#238). OPNsense's privileges cover a page for
   * GET and POST alike, so this server decides by verb: a read sends GET.
   * These five actions read but answer only a POST; each was checked in
   * OPNsense's source for every supported release, and none of them changes
   * anything (the reason is with each entry in POST_READS). Nothing else
   * counts: searches go out as GET through search().
   */
  static isPostRead(path: string): boolean {
    const segments = path.split('?')[0].replace(/^\/+/, '').replace(/^api\//, '').split('/');
    const norm = (x: string | undefined) => (x ?? '').replace(/_/g, '').toLowerCase();
    // diagnostics/log/<module>/<name>: returns the lines; one segment more (/clear) empties the log.
    if (norm(segments[0]) === 'diagnostics' && norm(segments[1]) === 'log') {
      return segments.length === 4 && /^[a-z0-9_-]+$/i.test(segments[2]) && /^[a-z0-9_-]+$/i.test(segments[3]);
    }
    const route = segments.slice(0, 3).map(norm).join('/');
    return POST_READS.some(r => r.route === route) && segments.length <= 3;
  }

  /**
   * Guard invoked at the top of every mutating request (POST/PUT/DELETE).
   * Returns a synthetic response to short-circuit with when the caller
   * should not proceed to the real network call (dry-run or blocked),
   * or `undefined` when the real request should proceed as normal.
   */
  private guardMutation(
    method: 'POST' | 'PUT' | 'DELETE',
    path: string,
    data?: any
  ): { result: string; dryRun?: boolean; readOnly?: boolean; message: string; wouldSend?: { method: string; path: string; data?: any } } | undefined {
    const refused = this.writeCheck?.(method, path);
    if (refused) {
      logger.warn(`[API Role] Blocked: ${refused}`);
      this.recordCall(method, path, undefined, data, undefined, 0, { code: 'ROLE', message: refused });
      throw new OPNSenseAPIError(`${refused} No request was sent.`, 403);
    }

    if (this.readOnly) {
      const message = `Blocked ${method} ${path}: client is in read-only mode (OPNSENSE_READ_ONLY). No request was sent.`;
      logger.warn('[API Read-Only] ' + message, { method, path, keys: payloadKeys(data) });
      logger.debug('[API Read-Only] payload', redactPayload(data));
      this.recordCall(method, path, undefined, data, undefined, 0, {
        code: 'READ_ONLY_MODE',
        message
      });
      throw new OPNSenseAPIError(message, 403);
    }

    if (this.dryRun) {
      const message = `DRY RUN: would have sent ${method} ${path} — request was not executed.`;
      logger.warn('[API Dry Run] ' + message, { method, path, keys: payloadKeys(data) });
      logger.debug('[API Dry Run] payload', redactPayload(data));
      const response = {
        result: 'dry-run',
        dryRun: true,
        message,
        wouldSend: { method, path, data }
      };
      this.recordCall(method, path, undefined, data, {
        status: 200,
        data: response,
        headers: {}
      }, 0);
      return response;
    }

    return undefined;
  }

  /**
   * Record an API call if a recorder is set
   */
  private recordCall(
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    path: string,
    params?: Record<string, any>,
    payload?: any,
    response?: any,
    duration?: number,
    error?: { code: string; message: string }
  ): void {
    if (!this.recorder) return;

    const call: Omit<APICall, 'id' | 'timestamp'> = {
      method,
      path,
      params,
      payload,
      duration
    };

    if (response) {
      call.response = {
        status: response.status,
        // A saved macro keeps no secrets (#238).
        data: scrubSecrets(response.data),
        headers: response.headers
      };
    }

    if (error) {
      call.error = error;
    }

    this.recorder(call);
  }

  /**
   * GET request - NO Content-Type header for OPNsense compatibility
   */
  async get<T = any>(path: string): Promise<T> {
    OPNSenseAPIClient.assertSafePath(path);
    const startTime = Date.now();
    const response = await this.axios.get(path, {
      headers: {
        'Accept': 'application/json'
        // NO Content-Type header for GET requests!
      }
    });

    const duration = Date.now() - startTime;

    if (isMissingEndpoint(response)) {
      this.recordCall('GET', path, undefined, undefined, response, duration, {
        code: 'NOT_FOUND',
        message: `Endpoint not found: ${path}`
      });
      throw new OPNSenseAPIError(`Endpoint not found: ${path}`, 404);
    }

    // Handle API errors returned with 200 status
    if (response.data && response.data.result === 'failed') {
      const errorMessage = this.extractErrorMessage(response.data) || 'API operation failed';
      this.recordCall('GET', path, undefined, undefined, response, duration, {
        code: 'API_FAILED',
        message: errorMessage
      });
      throw new OPNSenseAPIError(errorMessage, response.status, response.data);
    }

    if (response.status >= 200 && response.status < 300) {
      this.recordCall('GET', path, undefined, undefined, response, duration);
      return response.data;
    }

    const errorMessage = this.errorMessageFor(response, path);
    this.recordCall('GET', path, undefined, undefined, response, duration, {
      code: 'API_ERROR',
      message: errorMessage
    });
    throw new OPNSenseAPIError(errorMessage, response.status, response.data);
  }

  /**
   * A tool that only reads may send GET and the POSTs in POST_READS, nothing
   * else, whatever the mode or role (#238). A refusal here is a bug in the
   * tool, so it says so; no request is sent.
   */
  private assertToolMaySend(method: 'POST' | 'PUT' | 'DELETE', path: string): void {
    const scope = readOnlyTool.getStore();
    if (!scope || (method === 'POST' && OPNSenseAPIClient.isPostRead(path))) return;
    const message = `${scope.tool} only reads, so it may not send ${method} ${path}. No request was sent. This is a bug in the tool: please report it.`;
    logger.error('[API Verb Gate] ' + message);
    this.recordCall(method, path, undefined, undefined, undefined, 0, { code: 'READ_TOOL_WRITE', message });
    throw new OPNSenseAPIError(message, 403);
  }

  /**
   * An OPNsense search, sent as GET (#238): paging and the search phrase go in
   * the query string. Searches built on searchRecordsetBase (leases, ARP, DNS
   * queries, sessions...) read their parameters from POST only, so over GET
   * they return every row (up to 9999); the rows are then filtered here the
   * way OPNsense filters them: every word of the phrase must appear in some
   * field. Sorting is POST-only in OPNsense, so a search here is unsorted.
   */
  async search<T = any>(path: string, params: Record<string, string | number | boolean | undefined> = {}): Promise<T> {
    const { searchPhrase, ...rest } = params;
    const query = new URLSearchParams();
    for (const [k, v] of Object.entries({ current: 1, rowCount: -1, ...rest, ...(searchPhrase ? { searchPhrase } : {}) })) {
      if (v !== undefined && v !== '') query.set(k, String(v));
    }
    const res: any = await this.get(`${path}?${query.toString()}`);
    const words = String(searchPhrase ?? '').toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length || !Array.isArray(res?.rows)) return res;
    const rows = res.rows.filter((row: unknown) => {
      const text = JSON.stringify(row).toLowerCase();
      return words.every(w => text.includes(w));
    });
    return { ...res, rows, rowCount: rows.length, total: rows.length } as T;
  }

  /**
   * POST request - WITH Content-Type header
   */
  async post<T = any>(path: string, data: any = {}): Promise<T> {
    OPNSenseAPIClient.assertSafePath(path);
    this.assertToolMaySend('POST', path);
    const guarded = OPNSenseAPIClient.isPostRead(path)
      ? undefined
      : this.guardMutation('POST', path, data);
    if (guarded) return guarded as unknown as T;

    const startTime = Date.now();
    const response = await this.axios.post(path, data, {
      headers: {
        'Accept': 'application/json',
        'Content-Type': 'application/json'
      }
    });

    const duration = Date.now() - startTime;

    if (isMissingEndpoint(response)) {
      this.recordCall('POST', path, undefined, data, response, duration, {
        code: 'NOT_FOUND',
        message: `Endpoint not found: ${path}`
      });
      throw new OPNSenseAPIError(`Endpoint not found: ${path}`, 404);
    }

    // Handle API errors returned with 200 status
    if (response.data && response.data.result === 'failed') {
      const errorMessage = this.extractErrorMessage(response.data) || 'API operation failed';
      this.recordCall('POST', path, undefined, data, response, duration, {
        code: 'API_FAILED',
        message: errorMessage
      });
      throw new OPNSenseAPIError(errorMessage, response.status, response.data);
    }

    if (response.status >= 200 && response.status < 300) {
      this.recordCall('POST', path, undefined, data, response, duration);
      return response.data;
    }

    const errorMessage = this.errorMessageFor(response, path);
    this.recordCall('POST', path, undefined, data, response, duration, {
      code: 'API_ERROR',
      message: errorMessage
    });
    throw new OPNSenseAPIError(errorMessage, response.status, response.data);
  }

  /**
   * PUT request - WITH Content-Type header
   */
  async put<T = any>(path: string, data: any = {}): Promise<T> {
    this.assertToolMaySend('PUT', path);
    OPNSenseAPIClient.assertSafePath(path);
    const guarded = this.guardMutation('PUT', path, data);
    if (guarded) return guarded as unknown as T;

    const startTime = Date.now();
    const response = await this.axios.put(path, data, {
      headers: {
        'Accept': 'application/json',
        'Content-Type': 'application/json'
      }
    });

    const duration = Date.now() - startTime;

    if (isMissingEndpoint(response)) {
      this.recordCall('PUT', path, undefined, data, response, duration, {
        code: 'NOT_FOUND',
        message: `Endpoint not found: ${path}`
      });
      throw new OPNSenseAPIError(`Endpoint not found: ${path}`, 404);
    }

    if (response.status >= 200 && response.status < 300) {
      this.recordCall('PUT', path, undefined, data, response, duration);
      return response.data;
    }

    const errorMessage = this.errorMessageFor(response, path);
    this.recordCall('PUT', path, undefined, data, response, duration, {
      code: 'API_ERROR',
      message: errorMessage
    });
    throw new OPNSenseAPIError(errorMessage, response.status, response.data);
  }

  /**
   * DELETE request
   */
  async delete<T = any>(path: string): Promise<T> {
    this.assertToolMaySend('DELETE', path);
    OPNSenseAPIClient.assertSafePath(path);
    const guarded = this.guardMutation('DELETE', path);
    if (guarded) return guarded as unknown as T;

    const startTime = Date.now();
    const response = await this.axios.delete(path, {
      headers: {
        'Accept': 'application/json'
      }
    });

    const duration = Date.now() - startTime;

    if (isMissingEndpoint(response)) {
      this.recordCall('DELETE', path, undefined, undefined, response, duration, {
        code: 'NOT_FOUND',
        message: `Endpoint not found: ${path}`
      });
      throw new OPNSenseAPIError(`Endpoint not found: ${path}`, 404);
    }

    if (response.status >= 200 && response.status < 300) {
      this.recordCall('DELETE', path, undefined, undefined, response, duration);
      return response.data;
    }

    const errorMessage = this.errorMessageFor(response, path);
    this.recordCall('DELETE', path, undefined, undefined, response, duration, {
      code: 'API_ERROR',
      message: errorMessage
    });
    throw new OPNSenseAPIError(errorMessage, response.status, response.data);
  }

  // ===== VLAN METHODS =====

  /**
   * Search for VLANs using the working endpoint
   */
  async searchVlans(params: any = {}): Promise<any> {
    const searchParams = {
      current: params.current || 1,
      rowCount: params.rowCount || 100,
      searchPhrase: params.searchPhrase || ''
    };

    // Use the working endpoint
    return this.search('/interfaces/vlan_settings/searchItem', searchParams);
  }

  /**
   * Get all VLAN settings
   */
  async getVlanSettings(): Promise<any> {
    return this.get('/interfaces/vlan_settings/get');
  }

  /**
   * Add a new VLAN
   */
  async addVlan(vlanData: any): Promise<any> {
    return this.post('/interfaces/vlan_settings/addItem', { vlan: vlanData });
  }

  /**
   * Update a VLAN
   */
  async setVlan(uuid: string, vlanData: any): Promise<any> {
    return this.post(`/interfaces/vlan_settings/setItem/${uuid}`, { vlan: vlanData });
  }

  /**
   * Delete a VLAN
   */
  async delVlan(uuid: string): Promise<any> {
    return this.post(`/interfaces/vlan_settings/delItem/${uuid}`);
  }

  /**
   * Apply VLAN changes
   */
  async applyVlanChanges(): Promise<any> {
    return this.post('/interfaces/vlan_settings/reconfigure');
  }

  // ===== FIREWALL RULE METHODS =====

  /**
   * Search firewall rules
   */
  async searchFirewallRules(params: any = {}): Promise<any> {
    const searchParams = {
      current: params.current || 1,
      rowCount: params.rowCount || 1000,
      searchPhrase: params.searchPhrase || ''
    };
    return this.search('/firewall/filter/searchRule', searchParams);
  }

  // ===== BACKUP METHODS =====

  /**
   * Download current configuration
   */
  /**
   * GET a binary response (e.g. a zip) as a Buffer. A non-2xx answer throws
   * OPNSenseAPIError, as get() does, instead of being returned as the file.
   */
  async getBinary(path: string): Promise<Buffer> {
    OPNSenseAPIClient.assertSafePath(path);
    const response = await this.axios.get(path, { responseType: 'arraybuffer', headers: { Accept: '*/*' } });
    const data = Buffer.from(response.data ?? []);
    if (response.status < 200 || response.status >= 300) {
      let body: any = data.toString('utf8');
      try { body = JSON.parse(body); } catch { /* not JSON: keep the text */ }
      if ((response.status >= 300 && response.status < 400) || response.status === 403) {
        throw new OPNSenseAPIError(this.errorMessageFor({ ...response, data: body }, path), response.status, body);
      }
      const detail = (typeof body === 'object' && body !== null ? this.extractErrorMessage(body) : String(body).slice(0, 200)) || response.statusText;
      throw new OPNSenseAPIError(`GET ${path} failed with HTTP ${response.status}${detail ? `: ${detail}` : ''}`, response.status, body);
    }
    return data;
  }

  /**
   * GET an action whose privilege pattern changed spelling between releases.
   * OPNsense runs `getRoutes` and `get_routes` alike, but matches privileges
   * against the URL as sent, so one of them is a 403 for a limited key. Put
   * the current spelling first.
   */
  async getEitherSpelling<T = any>(current: string, older: string): Promise<T> {
    try {
      return await this.get<T>(current);
    } catch (error) {
      if (!(error instanceof OPNSenseAPIError) || error.statusCode !== 403) throw error;
      return this.get<T>(older);
    }
  }

  // ===== DNS/UNBOUND METHODS =====

  /**
   * Get Unbound DNS settings
   */
  async getUnboundSettings(): Promise<any> {
    return this.get('/unbound/settings/get');
  }

  /**
   * Get specific Unbound host override
   */
  async getUnboundHost(uuid: string): Promise<any> {
    return this.get(`/unbound/settings/getHostOverride/${uuid}`);
  }

  /**
   * Add Unbound host override (for DNS blocking)
   */
  async addUnboundHost(hostData: any): Promise<any> {
    return this.post('/unbound/settings/addHostOverride', { host: hostData });
  }

  /**
   * Update Unbound host override
   */
  async setUnboundHost(uuid: string, hostData: any): Promise<any> {
    return this.post(`/unbound/settings/setHostOverride/${uuid}`, { host: hostData });
  }

  /**
   * Delete Unbound host override
   */
  async delUnboundHost(uuid: string): Promise<any> {
    return this.post(`/unbound/settings/delHostOverride/${uuid}`);
  }

  /**
   * Get a specific DNSBL entry
   */
  async getDnsbl(uuid: string): Promise<any> {
    return this.get(`/unbound/settings/getDnsbl/${uuid}`);
  }

  /**
   * Add a DNSBL subscription entry
   */
  async addDnsbl(data: Record<string, unknown>): Promise<any> {
    return this.post('/unbound/settings/addDnsbl', { blocklist: data });
  }

  /**
   * Update a DNSBL subscription entry
   */
  async setDnsbl(uuid: string, data: Record<string, unknown>): Promise<any> {
    return this.post(`/unbound/settings/setDnsbl/${uuid}`, { blocklist: data });
  }

  /**
   * Delete a DNSBL subscription entry
   */
  async delDnsbl(uuid: string): Promise<any> {
    return this.post(`/unbound/settings/delDnsbl/${uuid}`);
  }

  /**
   * Apply Unbound configuration changes
   */
  async applyUnboundChanges(): Promise<any> {
    return this.post('/unbound/service/reconfigure');
  }

  // ===== ACME CLIENT METHODS =====

  /**
   * Get all ACME client settings (settings, accounts, certificates, validations, actions)
   */
  async getAcmeSettings(): Promise<any> {
    return this.get('/acmeclient/settings/get');
  }

  /**
   * Update ACME settings using the full nested path (the only reliable write endpoint).
   * Auto-wraps in { acmeclient: ... } — callers should pass the inner structure, e.g.:
   * { certificates: { certificate: { "uuid": { renewInterval: "30" } } } }
   */
  async setAcmeSettings(data: Record<string, unknown>): Promise<any> {
    return this.post('/acmeclient/settings/set', { acmeclient: data });
  }

  /**
   * Apply ACME configuration changes
   */
  async applyAcmeChanges(): Promise<any> {
    return this.post('/acmeclient/service/reconfigure');
  }

  /**
   * Add a new ACME automation action
   */
  async addAcmeAction(data: Record<string, unknown>): Promise<any> {
    return this.post('/acmeclient/actions/add', { action: data });
  }

  /**
   * Delete an ACME automation action
   */
  async delAcmeAction(uuid: string): Promise<any> {
    return this.post(`/acmeclient/actions/del/${uuid}`);
  }

  /**
   * Renew a certificate. The ACME client has no separate renew action: the
   * GUI's "Issue/Renew" button calls certificates/sign, and acme.sh renews
   * an already-issued certificate.
   */
  async renewAcmeCertificate(uuid: string): Promise<any> {
    return this.signAcmeCertificate(uuid);
  }

  /**
   * Issue (or renew) a specific certificate: POST acmeclient/certificates/sign/{uuid}.
   * Returns { response: <configd output> }, or { result: 'failed' } for an unknown uuid.
   */
  async signAcmeCertificate(uuid: string): Promise<any> {
    return this.post(`/acmeclient/certificates/sign/${uuid}`);
  }

  /**
   * Revoke a certificate: POST acmeclient/certificates/revoke/{uuid}.
   */
  async revokeAcmeCertificate(uuid: string): Promise<any> {
    return this.post(`/acmeclient/certificates/revoke/${uuid}`);
  }

  // ===== MONIT METHODS =====

  /**
   * Get all Monit settings (general, alerts, services, tests)
   */
  async getMonitSettings(): Promise<any> {
    return this.get('/monit/settings/get');
  }

  /**
   * Get Monit live status (running services and their states)
   */
  async getMonitStatus(): Promise<any> {
    return this.get('/monit/status/get');
  }

  /**
   * Get Monit service runtime status
   */
  async getMonitServiceStatus(): Promise<any> {
    return this.get('/monit/service/status');
  }

  /**
   * Get a specific Monit service by UUID
   */
  async getMonitService(uuid: string): Promise<any> {
    return this.get(`/monit/settings/getService/${uuid}`);
  }

  /**
   * Add a Monit service
   */
  async addMonitService(data: Record<string, unknown>): Promise<any> {
    return this.post('/monit/settings/addService', { service: data });
  }

  /**
   * Update a Monit service
   */
  async setMonitService(uuid: string, data: Record<string, unknown>): Promise<any> {
    return this.post(`/monit/settings/setService/${uuid}`, { service: data });
  }

  /**
   * Delete a Monit service
   */
  async delMonitService(uuid: string): Promise<any> {
    return this.post(`/monit/settings/delService/${uuid}`);
  }

  /**
   * Get a specific Monit test by UUID
   */
  async getMonitTest(uuid: string): Promise<any> {
    return this.get(`/monit/settings/getTest/${uuid}`);
  }

  /**
   * Add a Monit test
   */
  async addMonitTest(data: Record<string, unknown>): Promise<any> {
    return this.post('/monit/settings/addTest', { test: data });
  }

  /**
   * Update a Monit test
   */
  async setMonitTest(uuid: string, data: Record<string, unknown>): Promise<any> {
    return this.post(`/monit/settings/setTest/${uuid}`, { test: data });
  }

  /**
   * Delete a Monit test
   */
  async delMonitTest(uuid: string): Promise<any> {
    return this.post(`/monit/settings/delTest/${uuid}`);
  }

  /**
   * Get a specific Monit alert by UUID
   */
  async getMonitAlert(uuid: string): Promise<any> {
    return this.get(`/monit/settings/getAlert/${uuid}`);
  }

  /**
   * Add a Monit alert recipient
   */
  async addMonitAlert(data: Record<string, unknown>): Promise<any> {
    return this.post('/monit/settings/addAlert', { alert: data });
  }

  /**
   * Update a Monit alert recipient
   */
  async setMonitAlert(uuid: string, data: Record<string, unknown>): Promise<any> {
    return this.post(`/monit/settings/setAlert/${uuid}`, { alert: data });
  }

  /**
   * Delete a Monit alert recipient
   */
  async delMonitAlert(uuid: string): Promise<any> {
    return this.post(`/monit/settings/delAlert/${uuid}`);
  }

  /**
   * Apply Monit configuration changes (reconfigure)
   */
  async applyMonitChanges(): Promise<any> {
    return this.post('/monit/service/reconfigure');
  }

  // ===== COMMON UTILITY METHODS =====

  /**
   * Test connection
   */
  async testConnection(): Promise<{ success: boolean; version?: string; product?: string; error?: string; statusCode?: number }> {
    try {
      const result = await this.get<any>('/core/firmware/info');
      return { 
        success: true, 
        version: result.product_version,
        product: result.product_name 
      };
    } catch (error: any) {
      // Surface the HTTP status so callers can tell "these credentials are
      // wrong" (401) or "this host is not reachable" (no status) apart from
      // "these credentials are fine but lack the privilege for this one
      // endpoint" (403). See the probe handling in index.ts.
      return { 
        success: false, 
        error: error.message,
        statusCode: error instanceof OPNSenseAPIError ? error.statusCode : undefined
      };
    }
  }

  /**
   * Best-effort OPNsense version, for gating tools on the release that added
   * their API. `known` is what testConnection() already read from
   * core/firmware/info; when that probe was denied (least-privilege key) fall
   * back to diagnostics/system/system_information (24.7+), whose `versions[0]`
   * is e.g. "OPNsense 26.7.10p1-amd64". "Lobby: Dashboard" allows it, but up
   * to 25.1 that privilege names the path systemInformation, and OPNsense
   * matches privileges against the path as sent, so that spelling is tried
   * next. Returns null if none is readable; callers must then treat the
   * version as unknown, not as old.
   */
  async detectVersion(known?: string): Promise<string | null> {
    if (known) return known;
    for (const path of ['/diagnostics/system/system_information', '/diagnostics/system/systemInformation']) {
      try {
        const info = await this.get<any>(path);
        const first = Array.isArray(info?.versions) ? info.versions[0] : undefined;
        if (typeof first === 'string' && first) return first;
      } catch {
        // refused or absent: try the next spelling
      }
    }
    return null;
  }

  /**
   * Whether an endpoint exists: 'installed' on success, 'absent' on 404,
   * 'unknown' for anything else (403 from a least-privilege key, timeouts).
   * Used to learn whether a plugin is installed.
   */
  async probeEndpoint(path: string): Promise<'installed' | 'absent' | 'unknown'> {
    try {
      await this.get(path);
      return 'installed';
    } catch (error) {
      return error instanceof OPNSenseAPIError && error.statusCode === 404 ? 'absent' : 'unknown';
    }
  }
}

// Export for both TypeScript and JavaScript usage
export default OPNSenseAPIClient;