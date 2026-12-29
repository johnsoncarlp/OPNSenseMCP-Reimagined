// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Read-mostly status and diagnostics over the OPNsense API:
// gateways, firmware, ping, traceroute and firewall state clearing.
import { OPNSenseAPIClient, isDryRunResponse } from '../../api/client.js';
import { isIP } from 'node:net';
import { FirewallLogResource } from './firewall-log.js';

/** States dropped one by one per call, and at the same time. */
const KILL_MAX = 2000;
const KILL_PARALLEL = 8;

/** Dry-run mode does not start jobs on the firewall: say so instead of blaming OPNsense. */
export function refuseInDryRun(res: unknown, what: string): void {
  if (isDryRunResponse(res)) throw new Error(`Dry-run mode: ${what} would start a job on the firewall, so nothing was sent.`);
}

export interface GatewayStatus {
  name: string;
  status: string;      // Online, Offline, Latency, Packetloss ...
  loss: string;
  delay: string;
  stddev: string;
  monitor: string;
}

export interface PingResult {
  host: string;
  sent: number | null;
  received: number | null;
  loss: string | null;
  min: number | null;
  avg: number | null;
  max: number | null;
  error?: string;
}

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

export class StatusResource {
  constructor(private client: OPNSenseAPIClient) {}

  /** dpinger status of every gateway (OPNsense 20.7.4+). */
  async gateways(): Promise<GatewayStatus[]> {
    const res: any = await this.client.get('/routes/gateway/status');
    return (res?.items ?? []).map((g: any) => ({
      name: String(g.name ?? ''),
      status: String(g.status_translated ?? g.status ?? ''),
      loss: String(g.loss ?? ''),
      delay: String(g.delay ?? ''),
      stddev: String(g.stddev ?? ''),
      monitor: String(g.monitor ?? ''),
    }));
  }

  /**
   * Installed version and what the last update check found. This does not
   * start a new check; the firewall checks on its own schedule.
   *
   * Without a check, or after a failed one, OPNsense leaves the package lists
   * empty, as it does when up to date. `last_check` is only there after a
   * check, so `updatesAvailable` is null (unknown) in those cases.
   */
  async firmware(): Promise<Record<string, unknown>> {
    const r: any = await this.client.get('/core/firmware/status');
    const names = (list: any) => (Array.isArray(list) ? list.map((p: any) => p?.name ?? p).filter(Boolean) : []);
    // 'update' also covers removed and downgraded packages. 'upgrade' means only the
    // next major release is offered (majorUpgrade), which update_firmware does not install.
    const pending = r?.status === 'update' ||
      Boolean(r?.upgrade_packages?.length || r?.new_packages?.length || r?.reinstall_packages?.length);
    const checked = Boolean(r?.last_check);
    return {
      version: r?.product_version ?? r?.product?.product_version ?? null,
      os: r?.os_version ?? null,
      lastCheck: r?.last_check ?? null,
      updatesAvailable: pending ? true : !checked || r?.status === 'error' ? null : false,
      status: r?.status ?? null,
      statusMessage: r?.status_msg ?? null,
      ...(checked ? {} : { hint: 'No update check has run yet: run check_firmware_updates, then read this again.' }),
      upgradePackages: names(r?.upgrade_packages),
      newPackages: names(r?.new_packages),
      downloadSize: r?.download_size ?? null,
      needsReboot: String(r?.needs_reboot ?? '0') === '1',
      majorUpgrade: r?.upgrade_major_version || null,
      connection: r?.connection ?? null,
    };
  }

  /**
   * Ping from the firewall for `seconds` (one packet a second), then stop and
   * clean up the job. OPNsense 23.1.6+.
   */
  async ping(host: string, opts: { seconds?: number; family?: 'ip' | 'ip6'; sourceAddress?: string } = {}): Promise<PingResult> {
    const seconds = Math.min(Math.max(opts.seconds ?? 4, 1), 30);
    const settings: Record<string, string> = { hostname: host, fam: opts.family ?? 'ip', interval: '1' };
    if (opts.sourceAddress) settings.source_address = opts.sourceAddress;
    const set: any = await this.client.post('/diagnostics/ping/set', { ping: { settings } });
    refuseInDryRun(set, 'the ping');
    if (set?.result !== 'ok' || !set?.uuid) {
      throw new Error(`OPNsense refused the ping: ${JSON.stringify(set?.validations ?? set)}`);
    }
    const job = String(set.uuid);
    try {
      const started: any = await this.client.post(`/diagnostics/ping/start/${job}`, {});
      if (started?.status && started.status !== 'ok') throw new Error(`Ping did not start: ${JSON.stringify(started)}`);
      await sleep(seconds * 1000 + 500);
      const jobs: any = await this.client.search('/diagnostics/ping/search_jobs', { current: 1, rowCount: -1 });
      const row = (jobs?.rows ?? []).find((r: any) => r.id === job) ?? {};
      return {
        host,
        sent: row.send ?? null,
        received: row.received ?? null,
        loss: row.loss ?? null,
        min: row.min ?? null,
        avg: row.avg ?? null,
        max: row.max ?? null,
        ...(row.last_error ? { error: String(row.last_error) } : {}),
      };
    } finally {
      await this.client.post(`/diagnostics/ping/stop/${job}`, {}).catch(() => undefined);
      await this.client.post(`/diagnostics/ping/remove/${job}`, {}).catch(() => undefined);
    }
  }

  /** Traceroute from the firewall (OPNsense 23.1.7+). Can take up to a minute. */
  async traceroute(host: string, opts: { ipproto?: 'inet' | 'inet6'; protocol?: 'udp' | 'icmp'; sourceAddress?: string } = {}): Promise<any> {
    const settings: Record<string, string> = {
      hostname: host, ipproto: opts.ipproto ?? 'inet', protocol: opts.protocol ?? 'icmp',
    };
    if (opts.sourceAddress) settings.source_address = opts.sourceAddress;
    const res: any = await this.client.post('/diagnostics/traceroute/set', { traceroute: { settings } });
    refuseInDryRun(res, 'the traceroute');
    if (res?.result !== 'ok') throw new Error(`OPNsense refused the traceroute: ${JSON.stringify(res?.validations ?? res)}`);
    return res.response;
  }

  /** Try a TCP connection from the firewall (nc -z, 10 second timeout). OPNsense 23.1.7+. */
  async portProbe(host: string, port: number, opts: { ipproto?: 'inet' | 'inet6'; sourceAddress?: string } = {}): Promise<Record<string, unknown>> {
    const settings: Record<string, string> = { hostname: host, port: String(port), ipproto: opts.ipproto || 'inet', showtext: '0' };
    if (opts.sourceAddress) settings.source_address = opts.sourceAddress;
    const res: any = await this.client.post('/diagnostics/portprobe/set', { portprobe: { settings } });
    refuseInDryRun(res, 'the port probe');
    if (res?.result !== 'ok') throw new Error(`OPNsense refused the port probe: ${JSON.stringify(res?.validations ?? res)}`);
    const message = String(res.response?.message ?? '');
    if (!message) throw new Error('OPNsense gave no result, so the port was not tested.');
    return { host, port, open: /succeeded!/.test(message), message };
  }

  /**
   * Drop the firewall states that match `filter` (an address or network) or
   * were created by one rule (pf rule id, as get_firewall_log reports it).
   * Use after a rule change so existing connections are re-evaluated.
   * OPNsense 21.7+.
   */
  async killStates(opts: { filter?: string; ruleId?: string }): Promise<{ dropped: number | null; dryRun: boolean }> {
    if (!opts.filter && !opts.ruleId) throw new Error('Give a filter (address/network) or a ruleId; refusing to drop every state.');
    const filter = opts.filter?.trim();
    // OPNsense takes one plain IPv4 address as such. From anything else its
    // kill_states action strips '/', ':' and, in rule ids, '-': it would match
    // nothing, or another address (192.0.2.1/32 -> 192.0.2.132). So find those
    // states here and drop exactly them, by their ids.
    if (filter && isIP(filter) === 4 && !opts.ruleId) {
      const res: any = await this.client.post('/diagnostics/firewall/kill_states', { filter });
      if (res?.dryRun) return { dropped: null, dryRun: true };
      if (res?.result !== 'ok') throw new Error(`Dropping states failed: ${JSON.stringify(res)}`);
      return { dropped: typeof res.dropped_states === 'number' ? res.dropped_states : null, dryRun: false };
    }

    const { ids, truncated } = await new FirewallLogResource(this.client).stateIds({ host: filter, ruleId: opts.ruleId });
    if (truncated) throw new Error('Nothing dropped: the state table is too large to search completely. Use a single IPv4 address, or Firewall > Diagnostics > States.');
    if (ids.length > KILL_MAX) {
      throw new Error(`Nothing dropped: ${ids.length} states match, more than ${KILL_MAX}. Narrow it down, or use Firewall > Diagnostics > States.`);
    }
    let dropped = 0, dryRun = false;
    const failures: string[] = [];
    for (let i = 0; i < ids.length; i += KILL_PARALLEL) {
      await Promise.all(ids.slice(i, i + KILL_PARALLEL).map(async id => {
        try {
          const res: any = await this.client.post(`/diagnostics/firewall/del_state/${id}`, {});
          if (res?.dryRun) { dryRun = true; return; }
          // pfctl's own words: "killed 1 states", or 0 when it ended by itself.
          const killed = /killed (\d+) states?/.exec(String(res?.result ?? ''));
          if (!killed) throw new Error(String(res?.result ?? '').trim() || JSON.stringify(res));
          dropped += Number(killed[1]);
        } catch (error: any) {
          failures.push(error.message);
        }
      }));
    }
    if (failures.length) throw new Error(`${dropped} state(s) dropped, ${failures.length} of ${ids.length} not: ${failures[0]}`);
    return { dropped: dryRun ? null : dropped, dryRun };
  }

  /**
   * Reconfigure one interface, as Interfaces > Overview "Reload" does: a
   * DHCP interface asks for a new lease. Connections through it drop
   * briefly. OPNsense 24.1+.
   */
  async reloadInterface(name: string): Promise<{ interface: string; dryRun: boolean; message?: string }> {
    const info: any = await this.client.search('/interfaces/overview/interfaces_info', { current: 1, rowCount: -1 });
    const rows: any[] = info?.rows ?? [];
    const lc = name.toLowerCase();
    const hit = rows.find(r => r.identifier === name) ?? rows.find(r => String(r.description ?? '').toLowerCase() === lc)
      ?? rows.find(r => r.device === name);
    if (!hit?.identifier) {
      throw new Error(`Unknown interface "${name}". Interfaces: ${rows.filter(r => r.identifier).map(r => `${r.identifier} (${r.description})`).join(', ')}`);
    }
    const res: any = await this.client.post(`/interfaces/overview/reload_interface/${hit.identifier}`, {});
    if (res?.dryRun) return { interface: `${hit.identifier} (${hit.description})`, dryRun: true };
    if (res?.message === 'failed') throw new Error(`Reload of ${hit.identifier} failed.`);
    return { interface: `${hit.identifier} (${hit.description})`, dryRun: false, message: String(res?.message ?? '').trim() || undefined };
  }
}
