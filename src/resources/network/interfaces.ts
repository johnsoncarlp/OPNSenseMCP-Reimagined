// Interface Configuration Resource Implementation
// Manages OPNsense network interface settings including VLAN routing configuration
import { OPNSenseAPIClient } from '../../api/client.js';
import { logger } from '../../utils/logger.js';

/** One assigned interface, as interfaces/assignment reports it (option fields flattened). */
export interface InterfaceAssignment {
  identifier: string;    // lan, wan, opt3 ...
  descr: string;
  device: string;        // igb0, vlan0.200 ...
  enable: string;        // '1' | '0'
  blockpriv: string;     // '1' blocks RFC1918 sources
  blockbogons: string;   // '1' blocks bogon sources
  type4: string;
  type6: string;
  ipaddr: string;
  ipaddrv6: string;
  gateway: string;
  gatewayv6: string;
  mtu: string;
  pending_action: string;
}

export interface InterfaceUpdateResult {
  changed: boolean;
  dryRun: boolean;
  /** identifier -> fields actually sent (unchanged fields dropped) */
  changes: Record<string, Record<string, string>>;
  message: string;
}

export interface InterfaceOverview {
  name: string;
  device: string;
  identifier?: string;   // lan, wan, opt3 ... (what rules and settings use)
  status: string;
  ipaddr?: string;
  subnet?: string;
  gateway?: string;
  ipaddr6?: string;
  subnet6?: string;
  gateway6?: string;
  media?: string;
  statistics?: {
    packets_in: number;
    packets_out: number;
    bytes_in: number;
    bytes_out: number;
    errors_in: number;
    errors_out: number;
  };
}

export class InterfaceConfigResource {
  private client: OPNSenseAPIClient;
  private debugMode: boolean = process.env.MCP_DEBUG === 'true' || process.env.DEBUG_INTERFACES === 'true';

  constructor(client: OPNSenseAPIClient) {
    this.client = client;
  }

  /**
   * List all interfaces with their overview
   * Uses fallback endpoints for compatibility with OPNsense 25.7+
   */
  async listOverview(): Promise<InterfaceOverview[]> {
    if (this.debugMode) {
      logger.debug('[InterfaceConfig] Getting interface overview');
    }

    // interfaces/overview/interfaces_info (core 24.1+): one row per
    // assigned interface with its config, addresses and link state.
    try {
      const response = await this.client.get('/interfaces/overview/interfaces_info');
      const rows = Array.isArray(response?.rows) ? response.rows : [];
      if (rows.length > 0) {
        return rows.map((r: any) => InterfaceConfigResource.fromInterfacesInfo(r));
      }
    } catch (error) {
      if (this.debugMode) {
        logger.debug('[InterfaceConfig] interfaces_info failed, trying diagnostics endpoints');
      }
    }

    // Fallback for releases before 24.1: merge the diagnostics endpoints
    try {
      return await this.listOverviewFromDiagnostics();
    } catch (error) {
      if (this.debugMode) {
        logger.debug('[InterfaceConfig] Diagnostics fallback failed:', error);
      }
    }

    return [];
  }

  static fromInterfacesInfo(r: any): InterfaceOverview {
    const cfg = r?.config ?? {};
    // addr4/addr6 are the live addresses ("192.0.2.1/24"); config.ipaddr can be
    // a mode such as "dhcp", so it is only the fallback.
    const [a4, p4] = typeof r.addr4 === 'string' && r.addr4 ? r.addr4.split('/') : [undefined, undefined];
    const [a6, p6] = typeof r.addr6 === 'string' && r.addr6 ? r.addr6.split('/') : [undefined, undefined];
    return {
      name: r.description || cfg.descr || r.identifier || r.device,
      device: r.device,
      identifier: r.identifier || cfg.identifier || undefined,
      status: r.status || (r.enabled === false ? 'disabled' : 'unknown'),
      ipaddr: a4 || cfg.ipaddr || undefined,
      subnet: p4 || cfg.subnet || undefined,
      gateway: Array.isArray(r.gateways) && r.gateways.length ? String(r.gateways[0]) : undefined,
      ipaddr6: a6 || cfg.ipaddrv6 || undefined,
      subnet6: p6 || cfg.subnetv6 || undefined,
      media: r.media || undefined,
    };
  }

  /**
   * Fallback interface discovery using diagnostics endpoints, for releases
   * without interfaces/overview/interfaces_info (before 24.1).
   */
  private async listOverviewFromDiagnostics(): Promise<InterfaceOverview[]> {
    if (this.debugMode) {
      logger.debug('[InterfaceConfig] Fetching interfaces via diagnostics endpoints');
    }

    // Get interface names
    let interfaceNames: Record<string, string> = {};
    try {
      const namesResponse = await this.client.get('/diagnostics/interface/getInterfaceNames');
      if (namesResponse && typeof namesResponse === 'object') {
        interfaceNames = namesResponse;
      }
    } catch (error) {
      if (this.debugMode) {
        logger.debug('[InterfaceConfig] getInterfaceNames failed:', error);
      }
    }

    // Get interface statistics for additional details
    let interfaceStats: Record<string, any> = {};
    try {
      const statsResponse = await this.client.get('/diagnostics/interface/getInterfaceStatistics');
      if (statsResponse && typeof statsResponse === 'object') {
        interfaceStats = statsResponse;
      }
    } catch (error) {
      if (this.debugMode) {
        logger.debug('[InterfaceConfig] getInterfaceStatistics failed:', error);
      }
    }

    // Also try to get interface config details for IPs
    let interfaceConfig: Record<string, any> = {};
    try {
      const configResponse = await this.client.get('/diagnostics/interface/getInterfaceConfig');
      if (configResponse && typeof configResponse === 'object') {
        interfaceConfig = configResponse;
      }
    } catch (error) {
      if (this.debugMode) {
        logger.debug('[InterfaceConfig] getInterfaceConfig failed:', error);
      }
    }

    // Merge data from all sources
    const interfaces: InterfaceOverview[] = [];
    const allDevices = new Set([
      ...Object.keys(interfaceNames),
      ...Object.keys(interfaceStats),
      ...Object.keys(interfaceConfig)
    ]);

    for (const device of allDevices) {
      const name = interfaceNames[device] || device;
      const stats = interfaceStats[device] || {};
      const config = interfaceConfig[device] || {};

      interfaces.push({
        name: name,
        device: device,
        status: config.status || stats.status || (stats['packets received'] ? 'up' : 'unknown'),
        ipaddr: config.ipaddr || config.addr || config.ipv4?.[0]?.ipaddr,
        subnet: config.subnet || config.subnetbits || config.ipv4?.[0]?.subnetbits,
        gateway: config.gateway,
        ipaddr6: config.ipaddrv6 || config.addr6 || config.ipv6?.[0]?.ipaddr,
        subnet6: config.subnetv6 || config.prefixv6 || config.ipv6?.[0]?.subnetbits || config.ipv6?.[0]?.prefix,
        gateway6: config.gatewayv6,
        media: config.media || stats.media,
        statistics: stats ? {
          packets_in: parseInt(stats['packets received'] || stats.inpkts || '0', 10),
          packets_out: parseInt(stats['packets transmitted'] || stats.outpkts || '0', 10),
          bytes_in: parseInt(stats['bytes received'] || stats.inbytes || '0', 10),
          bytes_out: parseInt(stats['bytes transmitted'] || stats.outbytes || '0', 10),
          errors_in: parseInt(stats['input errors'] || stats.inerrs || '0', 10),
          errors_out: parseInt(stats['output errors'] || stats.outerrs || '0', 10)
        } : undefined
      });
    }

    if (this.debugMode) {
      logger.debug(`[InterfaceConfig] Diagnostics fallback found ${interfaces.length} interfaces`);
    }

    return interfaces;
  }



  // -------------------------------------------------------------------------
  // Per-interface settings: interfaces/assignment (OPNsense 26.7+)
  //
  // Changes are staged with setItem and take effect on reconfigure, which
  // applies EVERY pending interface change and restarts the interfaces
  // involved. So: never stage when someone else's changes are pending,
  // never reconfigure when nothing changed, and stage a batch before one
  // reconfigure.
  // -------------------------------------------------------------------------

  /** Fields this resource will change. Everything else is read-only here. */
  static readonly UPDATABLE = ['enable', 'blockpriv', 'blockbogons', 'descr', 'mtu'] as const;
  private static readonly BOOLEAN_FIELDS = new Set(['enable', 'blockpriv', 'blockbogons']);
  /** IPv4 types that mean "address comes from upstream": an external interface. */
  private static readonly EXTERNAL_TYPES4 = new Set(['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp']);

  /** Option fields come back as {value: {value, selected}}; keep the selected key(s). */
  static flattenAssignment(raw: any): InterfaceAssignment {
    const out: Record<string, string> = {};
    for (const [key, val] of Object.entries(raw ?? {})) {
      if (val && typeof val === 'object') {
        out[key] = Object.entries(val as Record<string, any>)
          .filter(([, o]) => o && typeof o === 'object' && Number(o.selected) === 1)
          .map(([k]) => k)
          .join(',');
      } else {
        out[key] = val == null ? '' : String(val);
      }
    }
    return {
      identifier: out.identifier ?? '',
      descr: out.descr ?? '',
      device: out.if ?? '',
      enable: out.enable ?? '',
      blockpriv: out.blockpriv ?? '',
      blockbogons: out.blockbogons ?? '',
      type4: out.type4 ?? '',
      type6: out.type6 ?? '',
      ipaddr: out.ipaddr ?? '',
      ipaddrv6: out.ipaddrv6 ?? '',
      gateway: out.gateway ?? '',
      gatewayv6: out.gatewayv6 ?? '',
      mtu: out.mtu ?? '',
      pending_action: out.pending_action ?? '',
    };
  }

  /**
   * Whether an interface faces upstream (a WAN): named wan, addressed by
   * DHCP/PPP, or with an upstream gateway set. Private and bogon blocking
   * belongs on these, so the bulk helpers never touch them.
   */
  static isExternal(a: InterfaceAssignment): boolean {
    return a.identifier === 'wan' ||
      InterfaceConfigResource.EXTERNAL_TYPES4.has(a.type4) ||
      Boolean(a.gateway) || Boolean(a.gatewayv6);
  }

  /** All assigned interfaces. */
  async listAssignments(): Promise<InterfaceAssignment[]> {
    const res: any = await this.client.post('/interfaces/assignment/search_item', { current: 1, rowCount: -1 });
    return (res?.rows ?? []).map((r: any) => InterfaceConfigResource.flattenAssignment({ ...r, if: r.if }));
  }

  /** Identifier (lan, opt3) for an identifier, description or device name; null if none matches. */
  async resolveIdentifier(name: string): Promise<string | null> {
    const rows = await this.listAssignments();
    const lc = name.toLowerCase();
    const hit = rows.find(r => r.identifier === name) ??
      rows.find(r => r.descr.toLowerCase() === lc) ??
      rows.find(r => r.device === name);
    return hit ? hit.identifier : null;
  }

  /** Settings of one interface, by identifier, description or device. */
  async getInterfaceConfig(interfaceName: string): Promise<InterfaceAssignment | null> {
    const id = await this.resolveIdentifier(interfaceName);
    if (!id) return null;
    const res: any = await this.client.get(`/interfaces/assignment/get_item/${encodeURIComponent(id)}`);
    return res?.interface ? InterfaceConfigResource.flattenAssignment(res.interface) : null;
  }

  /** True when interface changes are staged but not applied (by anyone). */
  async hasPendingChanges(): Promise<boolean> {
    const res: any = await this.client.get('/interfaces/assignment/pending');
    return res?.status === 'pending';
  }

  private static validateChange(change: Partial<InterfaceAssignment>): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [key, value] of Object.entries(change)) {
      if (value === undefined) continue;
      if (!(InterfaceConfigResource.UPDATABLE as readonly string[]).includes(key)) {
        throw new Error(`Field '${key}' cannot be changed here; allowed: ${InterfaceConfigResource.UPDATABLE.join(', ')}`);
      }
      const v = String(value);
      if (InterfaceConfigResource.BOOLEAN_FIELDS.has(key) && v !== '0' && v !== '1') {
        throw new Error(`Field '${key}' must be '0' or '1', got '${v}'`);
      }
      out[key] = v;
    }
    return out;
  }

  /**
   * Stage changes for several interfaces (identifier -> fields) and apply
   * them with one reconfigure. Fields already at the requested value are
   * dropped; if nothing is left, nothing is sent.
   */
  async updateInterfaces(changes: Record<string, Partial<InterfaceAssignment>>): Promise<InterfaceUpdateResult> {
    const staged: Record<string, Record<string, string>> = {};
    for (const [id, change] of Object.entries(changes)) {
      const wanted = InterfaceConfigResource.validateChange(change);
      const current = await this.getInterfaceConfig(id);
      if (!current || current.identifier !== id) throw new Error(`Interface '${id}' not found`);
      const diff = Object.fromEntries(Object.entries(wanted).filter(([k, v]) => (current as any)[k] !== v));
      if (Object.keys(diff).length) staged[id] = diff;
    }
    if (!Object.keys(staged).length) {
      return { changed: false, dryRun: false, changes: {}, message: 'Already set; nothing to apply.' };
    }
    if (await this.hasPendingChanges()) {
      throw new Error('Other interface changes are staged but not applied. Apply or discard them under ' +
        'Interfaces > Assignments first; applying now would apply them too.');
    }
    let dryRun = false;
    for (const [id, diff] of Object.entries(staged)) {
      const res: any = await this.client.post(`/interfaces/assignment/set_item/${encodeURIComponent(id)}`, { interface: diff });
      if (res?.dryRun) { dryRun = true; continue; }
      if (res?.result !== 'saved') {
        throw new Error(`OPNsense rejected the change to ${id}: ${JSON.stringify(res?.validations ?? res)}. ` +
          'Earlier interfaces in this batch may be staged; check Interfaces > Assignments.');
      }
    }
    const applied: any = await this.client.post('/interfaces/assignment/reconfigure', {});
    if (applied?.dryRun) dryRun = true;
    else if (applied?.status !== 'ok') {
      throw new Error(`Staged, but applying failed (${JSON.stringify(applied)}); the changes are still pending.`);
    }
    return {
      changed: !dryRun, dryRun, changes: staged,
      message: dryRun ? 'Dry run: nothing was sent.' : `Applied to ${Object.keys(staged).join(', ')}.`,
    };
  }

  /** Change one interface (by identifier, description or device). */
  async updateInterfaceConfig(interfaceName: string, change: Partial<InterfaceAssignment>): Promise<InterfaceUpdateResult> {
    const id = await this.resolveIdentifier(interfaceName);
    if (!id) throw new Error(`Interface '${interfaceName}' not found`);
    return this.updateInterfaces({ [id]: change });
  }

  /**
   * Stop blocking private and bogon source addresses on one internal
   * interface. Refuses external (WAN) interfaces; use updateInterfaceConfig
   * to change one of those deliberately.
   */
  async enableInterVLANRoutingOnInterface(interfaceName: string, extra: Partial<InterfaceAssignment> = {}): Promise<InterfaceUpdateResult> {
    const current = await this.getInterfaceConfig(interfaceName);
    if (!current) throw new Error(`Interface '${interfaceName}' not found`);
    if (InterfaceConfigResource.isExternal(current)) {
      throw new Error(`${current.identifier} (${current.descr}) looks like an external interface (WAN); ` +
        'refusing to turn off private/bogon blocking on it. Use interface_update_config to change it explicitly.');
    }
    return this.updateInterfaces({ [current.identifier]: { blockpriv: '0', blockbogons: '0', ...extra } });
  }

  /** The same on every internal interface, with one reconfigure. External interfaces are skipped. */
  async enableInterVLANRoutingOnAllInterfaces(): Promise<InterfaceUpdateResult & { skipped: Record<string, string> }> {
    const changes: Record<string, Partial<InterfaceAssignment>> = {};
    const skipped: Record<string, string> = {};
    for (const a of await this.listAssignments()) {
      if (InterfaceConfigResource.isExternal(a)) skipped[a.identifier] = `external (${a.descr})`;
      else if (a.blockpriv === '0' && a.blockbogons === '0') skipped[a.identifier] = 'already off';
      else changes[a.identifier] = { blockpriv: '0', blockbogons: '0' };
    }
    return { ...(await this.updateInterfaces(changes)), skipped };
  }

  /** Make sure a DMZ interface is enabled and does not drop private/bogon sources. */
  async configureDMZInterface(dmzInterface: string): Promise<InterfaceUpdateResult> {
    return this.enableInterVLANRoutingOnInterface(dmzInterface, { enable: '1' });
  }

  /**
   * Get interface statistics with fallback for OPNsense 25.7+
   */
  async getInterfaceStatistics(interfaceName: string): Promise<any> {
    // Try the legacy endpoint first
    try {
      const response = await this.client.get(`/interfaces/overview/getInterface/${interfaceName}`);
      if (response?.statistics || (response && !response.message)) {
        return response?.statistics || response;
      }
    } catch (error) {
      if (this.debugMode) {
        logger.debug(`[InterfaceConfig] Legacy stats endpoint failed for ${interfaceName}, trying diagnostics`);
      }
    }

    // Fallback to diagnostics endpoint
    try {
      const response = await this.client.get('/diagnostics/interface/getInterfaceStatistics');
      if (response && response[interfaceName]) {
        return response[interfaceName];
      }
    } catch (error) {
      logger.error(`Error getting statistics for ${interfaceName}:`, error);
    }

    return null;
  }
}

export default InterfaceConfigResource;