// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The state of the firewall itself: the dashboard's system widgets, System >
// Diagnostics > Activity and Services, and Reporting > Health.
import { OPNSenseAPIClient, isDryRunResponse } from '../../api/client.js';

const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));
const mb = (bytes: unknown) => Math.round(Number(bytes) / 1024 / 1024);

/** What the health data keeps: [step in seconds, hours covered], finest first (OPNsense's RRD archives). */
const HEALTH_ARCHIVES: ReadonlyArray<readonly [number, number]> = [[60, 20], [300, 60], [3600, 1860], [86400, 54816]];
const MAX_POINTS = 48;

export class SystemResource {
  constructor(private client: OPNSenseAPIClient) {}

  /**
   * Everything the dashboard shows about the system. One part that cannot be
   * read (no privilege, no sensors) doesn't hide the others: it is listed
   * under `unavailable` with the reason.
   */
  async status(): Promise<Record<string, unknown>> {
    const unavailable: Record<string, string> = {};
    const failures: unknown[] = [];
    const part = async (name: string, read: () => Promise<any>): Promise<any> => {
      try {
        return await read();
      } catch (e) {
        unavailable[name] = errorText(e);
        failures.push(e);
        return undefined;
      }
    };
    // 25.1 grants the camelCase spelling of these, later releases the other.
    const dashboard = (snake: string, camel: string) => part(snake, () => this.client.getEitherSpelling(
      `/diagnostics/system/system_${snake}`, `/diagnostics/system/system${camel}`));
    const [info, time, resources, disk, swap, temperature, mbuf, alerts] = await Promise.all([
      dashboard('information', 'Information'), dashboard('time', 'Time'), dashboard('resources', 'Resources'),
      dashboard('disk', 'Disk'), dashboard('swap', 'Swap'), dashboard('temperature', 'Temperature'), dashboard('mbuf', 'Mbuf'),
      part('alerts', () => this.client.get('/core/system/status')),
    ]);
    if (failures.length === 8) throw failures[0];
    const memory = resources?.memory;
    const buffers = mbuf?.['mbuf-statistics'];
    return {
      name: info?.name,
      versions: info?.versions,
      uptime: time?.uptime,
      bootTime: time?.boottime,
      time: time?.datetime,
      loadAverage: time?.loadavg,
      lastConfigChange: time?.config,
      memory: memory?.total ? {
        totalMB: mb(memory.total), usedMB: mb(memory.used), usedPercent: Math.round((Number(memory.used) / Number(memory.total)) * 100),
        ...(memory.arc ? { zfsCacheMB: mb(memory.arc) } : {}),
      } : undefined,
      // swapinfo -k: kilobytes.
      swap: (swap?.swap as any[] | undefined)?.map(d => ({ device: d.device, totalMB: Math.round(Number(d.total) / 1024), usedMB: Math.round(Number(d.used) / 1024) })),
      disks: (disk?.devices as any[] | undefined)?.map(d => ({
        mount: d.mountpoint, device: d.device, type: d.type, size: d.blocks, used: d.used, available: d.available, usedPercent: d.used_pct,
      })),
      temperatures: Array.isArray(temperature) ? temperature.map((t: any) => ({ sensor: t.device, type: t.type, celsius: Number(t.temperature) })) : undefined,
      mbufs: buffers ? { inUse: buffers['mbuf-current'], total: buffers['mbuf-total'], clustersInUse: buffers['cluster-current'], clustersMax: buffers['cluster-max'] } : undefined,
      alerts: alerts ? SystemResource.alerts(alerts) : undefined,
      ...(failures.length ? { unavailable } : {}),
    };
  }

  /** The notices of the GUI's status bell that aren't OK. */
  private static alerts(r: any): unknown[] {
    return Object.entries((r.subsystems ?? {}) as Record<string, any>)
      .filter(([, s]) => s?.statusCode !== 2)
      .map(([name, s]) => ({ name, status: s.status, title: s.title || undefined, message: s.message }));
  }

  /** The busiest threads, as `top` sorts them. */
  async processes(limit = 15): Promise<{ summary: string[]; processes: unknown[] }> {
    const r: any = await this.client.getEitherSpelling('/diagnostics/activity/get_activity', '/diagnostics/activity/getActivity');
    const rows: any[] = (r?.details ?? []).filter((p: any) => !/^idle\b/.test(String(p.COMMAND ?? '')) && !/\{idle\b/.test(String(p.COMMAND ?? '')));
    return {
      summary: (r?.headers ?? []).map((h: string) => h.trim()),
      processes: rows.slice(0, Math.min(Math.max(Math.trunc(limit) || 15, 1), 200)).map(p => ({
        pid: p.PID, user: p.USERNAME, cpu: p.WCPU ?? p.CPU, memory: p.RES, state: p.STATE, time: p.TIME, command: p.COMMAND,
      })),
    };
  }

  /** Reports under Reporting > Health, by the name `health()` takes. */
  async healthReports(): Promise<{ reports: Record<string, string[]>; note: string }> {
    const r: any = await this.client.getEitherSpelling('/diagnostics/systemhealth/get_rrd_list', '/diagnostics/systemhealth/getRRDlist');
    const reports: Record<string, string[]> = {};
    for (const [topic, items] of Object.entries((r?.data ?? {}) as Record<string, any>)) {
      reports[topic] = Object.values(items as Record<string, string>).map(item => `${item}-${topic}`);
    }
    return {
      reports,
      note: Object.keys(reports).length ? 'Call again with one of these as `report`.' : 'No history is kept: Reporting > Settings > Round-Robin-Database is off.',
    };
  }

  /** One report over the last `hours`, averaged into at most 48 points per series. */
  async health(report: string, hours = 24): Promise<Record<string, unknown>> {
    if (!/^[A-Za-z0-9_.-]+$/.test(report)) throw new Error(`"${report}" is not a report name. Call get_system_health without report for the list.`);
    const from = Date.now() - hours * 3600_000;
    // The finest archive that goes back far enough.
    const at = HEALTH_ARCHIVES.findIndex(([, covers]) => covers >= hours);
    const detail = at < 0 ? HEALTH_ARCHIVES.length - 1 : at;
    const read = async (args: string): Promise<any> => {
      const answer: any = await this.client.getEitherSpelling(
        `/diagnostics/systemhealth/get_system_health/${report}/${args}`, `/diagnostics/systemhealth/getSystemHealth/${report}/${args}`);
      if (answer?.title === 'error' || !answer?.set) throw new Error(`No health report "${report}". Call get_system_health without report for the list.`);
      return answer;
    };
    // 25.1 has an unused argument before the archive, and answers step 0 without it.
    let r = await read(`${detail}`);
    if (!r.set.step_size) r = await read(`0/${detail}`);
    if (r.set.step_size !== HEALTH_ARCHIVES[detail][0]) throw new Error(`OPNsense returned no data set for "${report}" over ${hours} hours.`);
    const data = (r.set.data ?? []) as Array<{ key: string; values: Array<[number, number | null]> }>;
    // Before 26.1.9 a gap is 0, not null. When every series is 0 at once, a
    // system report has a gap (the CPU or memory is never all 0); for traffic
    // and packets it can also be an idle interface, so that is only noted.
    const busy = new Set(data.flatMap(s => s.values.filter(([, v]) => v !== null && v !== 0).map(([t]) => t)));
    const isGap = (t: number) => report.endsWith('-system') && !busy.has(t);
    const zeros = data.some(s => s.values.some(([t, v]) => t >= from && v === 0 && !busy.has(t) && !isGap(t)));
    const series = data.map(s => {
      const values = s.values.filter(([t, v]) => t >= from && v !== null && !isGap(t)) as Array<[number, number]>;
      if (!values.length) return { key: s.key, points: [] };
      const all = values.map(([, v]) => v);
      const size = Math.ceil(values.length / MAX_POINTS);
      const points: Array<[string, number]> = [];
      for (let i = 0; i < values.length; i += size) {
        const chunk = values.slice(i, i + size);
        points.push([new Date(chunk[0][0]).toISOString(), round(chunk.reduce((sum, [, v]) => sum + v, 0) / chunk.length)]);
      }
      return {
        key: s.key, latest: round(all[all.length - 1]), min: round(Math.min(...all)),
        avg: round(all.reduce((a, b) => a + b, 0) / all.length), max: round(Math.max(...all)), points,
      };
    });
    return {
      report, title: r.title?.trim(), unit: r['y-axis_label'] || undefined, hours, stepSeconds: r.set.step_size, series,
      ...(!series.some(s => s.points.length) ? { note: 'No data for this period.' }
        : zeros ? { note: 'Before OPNsense 26.1.9, 0 can also mean that nothing was recorded, for example while the firewall was off.' } : {}),
    };
  }

  /** Start, stop or restart a service (see controlService). */
  control(id: string, action: 'start' | 'stop' | 'restart') { return controlService(this.client, id, action); }

  /** Every service OPNsense knows, plugins included. */
  async services(running?: boolean): Promise<Array<Record<string, unknown>>> {
    const r: any = await this.client.search('/core/service/search', { current: 1, rowCount: -1, searchPhrase: '' });
    return ((r?.rows ?? []) as any[])
      .map(s => ({ id: s.id, description: s.description, running: Number(s.running) === 1, locked: Number(s.locked) === 1 }))
      .filter(s => running === undefined || s.running === running);
  }
}

/** Services that carry the API itself: stopping or restarting them cuts this server off mid-call. */
const API_SERVICES = new Set(['configd', 'webgui']);
/** Services that may be restarted but not stopped: syslog-ng keeps the audit trail, openssh carries the SSH fallback (#229). */
const NO_STOP: Record<string, string> = {
  'syslog-ng': 'it writes the logs, the record of what was changed',
  openssh: 'it carries the SSH access this server falls back to',
};

/**
 * Start, stop or restart a service by its id from list_services (#194). OPNsense
 * always answers "ok", so the result is read back from the service list.
 */
export async function controlService(client: OPNSenseAPIClient, id: string, action: 'start' | 'stop' | 'restart',
  wait: (ms: number) => Promise<void> = ms => new Promise(r => setTimeout(r, ms))): Promise<Record<string, unknown>> {
  const list = async () => (((await client.search('/core/service/search', { current: 1, rowCount: -1, searchPhrase: '' })) as any)?.rows ?? []) as any[];
  const before = (await list()).find(s => s.id === id);
  if (!before) throw new Error(`There is no service "${id}". Use list_services for the ids`);
  const [name, instance = ''] = String(id).split('/');
  if (API_SERVICES.has(name)) throw new Error(`"${id}" serves the API this server uses: ${action === 'start' ? 'it is running if this call arrived' : 'that would cut it off'}. Use the web interface or the console`);
  const locked = Number(before.locked) === 1;
  if (locked && action === 'stop') throw new Error(`"${id}" is locked: OPNsense does not offer to stop it`);
  if (action === 'stop' && Object.hasOwn(NO_STOP, name)) throw new Error(`"${id}" is not stopped from here: ${NO_STOP[name]}. Restart it instead, or stop it in the web interface`);
  const res = await client.post(`/core/service/${action}/${encodeURIComponent(name)}${instance ? '/' + encodeURIComponent(instance) : ''}`, {});
  const was = Number(before.running) === 1;
  if (isDryRunResponse(res)) return { service: id, action, dryRun: true, wasRunning: was };
  if ((res as any)?.result !== 'ok') throw new Error(`OPNsense did not ${action} "${id}": ${JSON.stringify(res)}`);
  const want = action !== 'stop';
  if (locked) return { service: id, action, wasRunning: was, running: 'not checked: OPNsense does not report the state of a locked service reliably' };
  let now: any;
  for (let i = 0; i < 15; i++) {
    now = (await list()).find(s => s.id === id);
    if ((Number(now?.running) === 1) === want) return { service: id, action, wasRunning: was, running: want };
    await wait(1000);
  }
  throw new Error(`OPNsense answered "ok", but "${id}" is ${Number(now?.running) === 1 ? 'still running' : 'not running'} 15 seconds later`);
}

const round = (n: number) => Number(n.toPrecision(5));
