// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Firmware updates and ZFS boot-environment snapshots over the API.
//   core/firmware check/update 21.1.3+, upgradestatus 19.7+
//   core/snapshots 24.7.3+ (ZFS installs only)
// Only minor updates ("update") are offered. Major upgrades ("upgrade")
// stay in the GUI, where the release notes and plugin checks are.
import { OPNSenseAPIClient } from '../../api/client.js';

const UUID_RE = /^[0-9a-f-]{36}$/i;

export class FirmwareResource {
  constructor(private client: OPNSenseAPIClient) {}

  /** Refresh the update catalogue (runs in the background on the firewall). */
  async check(): Promise<{ started: boolean; dryRun?: boolean }> {
    const res: any = await this.client.post('/core/firmware/check', {});
    if (res?.dryRun) return { started: false, dryRun: true };
    if (res?.status !== 'ok') throw new Error(`Update check did not start: ${JSON.stringify(res)}`);
    return { started: true };
  }

  /** Install pending minor updates. May restart services or reboot the firewall. */
  async update(): Promise<{ started: boolean; dryRun?: boolean }> {
    const res: any = await this.client.post('/core/firmware/update', {});
    if (res?.dryRun) return { started: false, dryRun: true };
    if (res?.status !== 'ok') throw new Error(`Update did not start: ${JSON.stringify(res)}`);
    return { started: true };
  }

  /** Progress of the running (or last) check/update: running, done, reboot or error, plus the log tail. */
  async progress(lines = 30): Promise<{ status: string; log: string }> {
    const res: any = await this.client.get('/core/firmware/upgradestatus');
    const log = String(res?.log ?? '').trimEnd().split('\n');
    return { status: String(res?.status ?? 'unknown'), log: log.slice(-Math.max(lines, 1)).join('\n') };
  }

  // ---- snapshots ----

  async snapshotsSupported(): Promise<boolean> {
    const res: any = await this.client.get('/core/snapshots/is_supported');
    return Boolean(res?.supported);
  }

  async listSnapshots(): Promise<any[]> {
    const res: any = await this.client.search('/core/snapshots/search', { current: 1, rowCount: -1 });
    // Without ZFS, 26.7.11 answers with a row count and null rows.
    const rows = (res?.rows ?? []).filter((r: any) => r && typeof r === 'object');
    return Promise.all(rows.map(async (r: any) => ({
      uuid: r.uuid, name: r.name, created: r.created_str ?? r.created, size: r.size,
      active: r.active && r.active !== '-' ? r.active : '', note: await this.snapshotNote(r.uuid) ?? '',
    })));
  }

  /** The list leaves notes out; one snapshot has its note, from 26.1 on. undefined = this release keeps none. */
  private async snapshotNote(uuid: unknown): Promise<string | undefined> {
    if (!UUID_RE.test(String(uuid))) return undefined;
    const res: any = await this.client.get(`/core/snapshots/get/${uuid}`);
    return typeof res?.note === 'string' ? res.note : undefined;
  }

  async createSnapshot(name?: string, note?: string): Promise<{ dryRun: boolean; name: string; uuid?: string; warning?: string }> {
    if (!(await this.snapshotsSupported())) throw new Error('Snapshots need a ZFS install; this firewall does not support them.');
    const snap = name || `mcp-${new Date().toISOString().replace(/[-:]/g, '').slice(0, 13)}`;
    if (!/^[A-Za-z0-9._-]+$/.test(snap)) throw new Error('Snapshot names may contain letters, digits, dot, dash and underscore only.');
    const res: any = await this.client.post('/core/snapshots/add', { name: snap, note: note ?? '' });
    if (res?.dryRun) return { dryRun: true, name: snap };
    if (res?.status && res.status !== 'ok') throw new Error(`Snapshot not created: ${JSON.stringify(res)}`);
    const created = (await this.listSnapshots()).find(s => s.name === snap);
    if (!created) throw new Error(`Snapshot ${snap} was not found after creating it: ${JSON.stringify(res)}`);
    return { dryRun: false, name: snap, uuid: created.uuid,
      ...(note && created.note !== note ? { warning: created.note ? `OPNsense shortened the note to: ${created.note}` : 'The note was not kept: OPNsense stores notes from 26.1 on.' } : {}) };
  }

  async deleteSnapshot(id: string): Promise<{ dryRun: boolean; name: string }> {
    const all = await this.listSnapshots();
    const snap = all.find(s => s.uuid === id || s.name === id);
    if (!snap) throw new Error(`No snapshot "${id}".`);
    if (snap.active) throw new Error(`Snapshot ${snap.name} is the active boot environment (${snap.active}); refusing to delete it.`);
    if (!UUID_RE.test(String(snap.uuid))) throw new Error(`Snapshot ${snap.name} has no usable id.`);
    const res: any = await this.client.post(`/core/snapshots/del/${snap.uuid}`, {});
    if (res?.dryRun) return { dryRun: true, name: snap.name };
    if (res?.status && res.status !== 'ok') throw new Error(`Snapshot not deleted: ${JSON.stringify(res)}`);
    return { dryRun: false, name: snap.name };
  }
}
