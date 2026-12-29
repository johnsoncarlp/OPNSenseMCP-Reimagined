// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Packet capture over the OPNsense API (diagnostics/packet_capture, 22.7.7+).
// Settings live in memory and the capture in /tmp on the firewall; nothing
// in the firewall configuration changes.
import { refuseInDryRun } from './status.js';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { OPNSenseAPIClient, isDryRunResponse } from '../../api/client.js';

export interface CaptureOptions {
  interfaces: string[];          // identifiers (lan, opt3) or descriptions (IoT)
  host?: string;                 // "192.0.2.5", "192.0.2.0/24", "192.0.2.5 and not 192.0.2.6"
  port?: number;
  portNot?: boolean;
  protocol?: string;             // any, TCP, UDP, ICMP, IPV6-ICMP, ...
  protocolNot?: boolean;
  family?: 'any' | 'ip' | 'ip6' | 'arp';
  count?: number;                // stop after this many packets (0 = until stopped)
  snaplen?: number;
  promiscuous?: boolean;
  description?: string;
}

export interface CapturedPacket { time: string; interface: string; srcMac?: string | null; dstMac?: string | null; summary: string }

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
const JOB_RE = /^[0-9a-f-]{36}$/i;
/** A plain file name: no directories, no leading dot. */
const FILE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** Where downloaded captures go: CAPTURE_PATH, default ~/.opnsense-mcp/captures. */
export function captureDir(): string {
  return process.env.CAPTURE_PATH || path.join(os.homedir(), '.opnsense-mcp', 'captures');
}

export class PacketCaptureResource {
  /**
   * @param deviceOf optional lookup from an interface identifier (lan, opt3)
   *        to its device (igc1, vlan0.200); the capture API wants devices.
   */
  constructor(private client: OPNSenseAPIClient, private deviceOf?: (name: string) => Promise<string | null>) {}

  /** Map names to the device names the capture API accepts ("igc0 [PrimaryWAN]" -> igc0). */
  private async ifaceIds(names: string[]): Promise<string> {
    if (!names?.length) throw new Error('Give at least one interface to capture on.');
    const res: any = await this.client.get('/diagnostics/packet_capture/get');
    const options: Record<string, any> = res?.packetcapture?.settings?.interface ?? {};
    const byLabel = new Map<string, string>();
    for (const [dev, opt] of Object.entries<any>(options)) {
      byLabel.set(dev.toLowerCase(), dev);
      const m = /\[(.+)\]\s*$/.exec(String(opt?.value ?? ''));
      if (m) byLabel.set(m[1].toLowerCase(), dev);
    }
    const out: string[] = [];
    for (const n of names) {
      let dev = byLabel.get(n.toLowerCase()) ?? null;
      if (!dev && this.deviceOf) {
        try { const d = await this.deviceOf(n); dev = d && byLabel.get(d.toLowerCase()) ? byLabel.get(d.toLowerCase())! : null; } catch { dev = null; }
      }
      if (!dev) {
        const known = Object.entries<any>(options).map(([d, o]) => String(o?.value ?? d)).join(', ');
        throw new Error(`Unknown interface "${n}". Capturable interfaces: ${known}`);
      }
      out.push(dev);
    }
    return out.join(',');
  }

  private job(id: string): string {
    if (!JOB_RE.test(id)) throw new Error(`Not a capture job id: ${id}`);
    return id;
  }

  /** Configure and start a capture; returns the job id. */
  async start(o: CaptureOptions): Promise<string> {
    const settings: Record<string, string> = {
      interface: await this.ifaceIds(o.interfaces),
      fam: o.family ?? 'any',
      protocol: o.protocol ?? 'any',
      protocol_not: o.protocolNot ? '1' : '0',
      port_not: o.portNot ? '1' : '0',
      promiscuous: o.promiscuous ? '1' : '0',
      count: String(o.count ?? 100),
    };
    // OPNsense adds tcpdump's `host` or `net` itself, and refuses the words.
    if (o.host) settings.host = o.host.replace(/\b(?:host|net)\s+/gi, '').trim();
    if (o.port) settings.port = String(o.port);
    if (o.snaplen) settings.snaplen = String(o.snaplen);
    if (o.description) settings.description = o.description;
    const set: any = await this.client.post('/diagnostics/packet_capture/set', { packetcapture: { settings } });
    refuseInDryRun(set, 'the packet capture');
    if (set?.result !== 'ok' || !set?.uuid) {
      throw new Error(`OPNsense refused the capture settings: ${JSON.stringify(set?.validations ?? set)}`);
    }
    const started: any = await this.client.post(`/diagnostics/packet_capture/start/${set.uuid}`, {});
    if (started?.status !== 'ok') throw new Error(`Capture did not start: ${JSON.stringify(started)}`);
    return String(set.uuid);
  }

  async list(): Promise<any[]> {
    const res: any = await this.client.search('/diagnostics/packet_capture/search_jobs', { current: 1, rowCount: -1 });
    return (res?.rows ?? []).map((r: any) => ({
      id: r.id, status: r.status, interface: r.interface, host: r.host || '', port: r.port || '',
      protocol: r.protocol, count: r.count, description: r.description || '', started: r.started ?? r.date ?? undefined,
    }));
  }

  async stop(id: string): Promise<{ dryRun: boolean }> {
    const res = await this.client.post(`/diagnostics/packet_capture/stop/${this.job(id)}`, {});
    this.assertDone(res, id, 'stop');
    return { dryRun: isDryRunResponse(res) };
  }

  async remove(id: string): Promise<{ dryRun: boolean }> {
    const res = await this.client.post(`/diagnostics/packet_capture/remove/${this.job(id)}`, {});
    this.assertDone(res, id, 'delete');
    return { dryRun: isDryRunResponse(res) };
  }

  private assertDone(res: any, id: string, what: string): void {
    if (isDryRunResponse(res) || res?.status === 'ok') return;
    throw new Error(`OPNsense did not ${what} capture ${id}: ${res?.status_msg ?? 'there is no such job (list_packet_captures)'}`);
  }

  /** Decoded packets (tcpdump -n -e), at most `limit` per interface (the firewall caps at ~500). */
  async view(id: string, detail: 'normal' | 'medium' | 'high' = 'normal', limit = 200): Promise<{ packets: CapturedPacket[]; truncated: boolean }> {
    const res: any = await this.client.get(`/diagnostics/packet_capture/view/${this.job(id)}/${detail}`);
    if (res?.status !== 'ok') throw new Error(`Could not read capture ${id}: ${JSON.stringify(res)}`);
    const packets: CapturedPacket[] = [];
    let truncated = false;
    for (const [dev, data] of Object.entries<any>(res.interfaces ?? {})) {
      const rows: any[] = data?.rows ?? [];
      if (rows.length > limit) truncated = true;
      for (const r of rows.slice(0, limit)) {
        packets.push({ time: r.timestamp, interface: data.name || dev, srcMac: r.esrc, dstMac: r.edst, summary: String(r.raw ?? '').trim() });
      }
    }
    packets.sort((a, b) => a.time.localeCompare(b.time));
    return { packets, truncated };
  }

  /**
   * Save the capture (a zip of .pcap files, one per interface) for Wireshark,
   * as `fileName` in the captures directory ({@link captureDir}). Never
   * writes elsewhere and never replaces an existing file.
   */
  async download(id: string, fileName?: string): Promise<string> {
    const job = this.job(id);
    let name = fileName ?? `opnsense-capture-${job}-${new Date().toISOString().replace(/[:.]/g, '-')}.zip`;
    if (!FILE_NAME_RE.test(name)) {
      throw new Error('fileName must be a plain file name (letters, digits, ".", "_", "-"; no directories). ' +
        `Captures are saved in ${captureDir()} (set CAPTURE_PATH to change it).`);
    }
    if (!name.toLowerCase().endsWith('.zip')) name += '.zip';
    const dir = path.resolve(captureDir());
    const file = path.join(dir, name);
    const data = await this.client.getBinary(`/diagnostics/packet_capture/download/${job}`);
    if (!data.length) throw new Error(`Capture ${id} has no file to download (was it removed?)`);
    // A zip starts with "PK"; anything else (an error page, JSON) is not a capture.
    if (data[0] !== 0x50 || data[1] !== 0x4b) {
      throw new Error(`Capture ${id}: OPNsense did not return a zip file: ${data.subarray(0, 120).toString('utf8')}`);
    }
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try {
      fs.writeFileSync(file, data, { flag: 'wx', mode: 0o600 });
    } catch (e: any) {
      if (e?.code === 'EEXIST') throw new Error(`${file} already exists; choose another fileName`);
      throw e;
    }
    return file;
  }

  /**
   * One shot: capture for up to `seconds` (or until `count` packets), stop,
   * return the decoded packets, and delete the job unless keep is set.
   */
  async capture(o: CaptureOptions & { seconds?: number; detail?: 'normal' | 'medium' | 'high'; limit?: number; keep?: boolean }) {
    const seconds = Math.min(Math.max(o.seconds ?? 10, 1), 120);
    const id = await this.start({ ...o, count: o.count ?? 200 });
    try {
      const deadline = Date.now() + seconds * 1000;
      while (Date.now() < deadline) {
        await sleep(Math.min(2000, Math.max(deadline - Date.now(), 0)));
        const job = (await this.list()).find(j => j.id === id);
        if (job && job.status !== 'running') break;     // count reached
      }
      await this.stop(id);
      const view = await this.view(id, o.detail ?? 'normal', o.limit ?? 200);
      return { jobId: o.keep ? id : undefined, seconds, ...view };
    } finally {
      if (!o.keep) await this.remove(id).catch(() => undefined);
    }
  }
}
