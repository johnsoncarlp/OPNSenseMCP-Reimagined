// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// OPNsense configuration backups.
//
// Two kinds, kept apart because only one of them can be restored over the API:
//  - Firewall config history: OPNsense writes /conf/backup/config-<time>.xml on
//    every configuration change. Listed by core/backup/backups/this and
//    restorable with core/backup/revert_backup/{id} (both 23.7.6+).
//  - Local copies: create_backup downloads the current config.xml to this
//    machine for safekeeping. There is no API to upload a config file, so a
//    local copy is restored through the GUI (System: Configuration: Backups).
import fs from 'fs';
import os from 'os';
import path from 'path';
import { OPNSenseAPIClient } from '../../api/client.js';

/** Config tags whose values are secrets: password hashes, keys, shared secrets. */
const SECRET_TAG = /pass|pw$|secret|key|token|priv|prv|psk|seed|otp|community|hash|bcrypt|^tls$/i;
/** A line that is key material on its own: PEM armour, or a long base64 or hex run. */
const KEY_MATERIAL = /^\s*(-----(BEGIN|END) [A-Z0-9 ]+-----|[A-Za-z0-9+/]{40,}={0,2}|[0-9a-fA-F]{32,})\s*$/;

/**
 * Blank secret values in `diff -u` lines of config.xml. A value can span lines
 * (PEM keys), so an open secret tag hides everything up to its closing tag,
 * tracked apart for the old (-) and new (+) file; and a hunk can start inside
 * one, so lines that look like key material are hidden on their own too.
 */
export function redactConfigDiff(lines: string[]): { lines: string[]; redacted: number } {
  let redacted = 0;
  const open: { old: string | null; new: string | null } = { old: null, new: null };
  const out = lines.map(line => {
    if (/^(@@|--- |\+\+\+ )/.test(line)) return line;
    const mark = line[0] ?? '', body = line.slice(1);
    const sides: ('old' | 'new')[] = mark === '-' ? ['old'] : mark === '+' ? ['new'] : ['old', 'new'];
    const inside = sides.map(side => open[side]).find(Boolean);
    if (inside) {
      redacted++;
      const end = body.indexOf(`</${inside}>`);
      if (end < 0) return `${mark}[REDACTED]`;
      for (const side of sides) if (open[side] === inside) open[side] = null;
      return `${mark}[REDACTED]${body.slice(end)}`;
    }
    let text = body.replace(/<([A-Za-z0-9_-]+)>([^<]+)<\/\1>/g, (all, tag: string) => SECRET_TAG.test(tag) ? (redacted++, `<${tag}>[REDACTED]</${tag}>`) : all);
    // The end of a value whose start is outside the hunk.
    const closing = /^([^<]+)<\/([A-Za-z0-9_-]+)>/.exec(text);
    if (closing && SECRET_TAG.test(closing[2]) && closing[1].trim()) {
      redacted++;
      text = text.replace(closing[1], closing[1].match(/^\s*/)![0] + '[REDACTED]');
    }
    const opening = /<([A-Za-z0-9_-]+)>([^<]*)$/.exec(text);
    if (opening && SECRET_TAG.test(opening[1])) {
      for (const side of sides) open[side] = opening[1];
      redacted++;
      text = `${text.slice(0, opening.index)}<${opening[1]}>[REDACTED]`;
    } else if (KEY_MATERIAL.test(text)) {
      redacted++;
      text = text.replace(/\S[\s\S]*\S|\S/, '[REDACTED]');
    }
    return mark + text;
  });
  return { lines: out, redacted };
}

export interface FirewallConfigRevision {
  id: string;            // config-1796493216.16.xml, the id revert_backup takes
  time: string;          // ISO timestamp
  description: string;   // what changed, e.g. "/api/firewall/alias/set_item made changes"
  username: string;
  size: number;
}

export interface LocalBackup {
  id: string;
  path: string;
  time: string;
  size: number;
  description?: string;
}

const REVISION_ID = /^config-\d+(\.\d+)?\.xml$/;

/** Default outside any working directory: config.xml holds password hashes, keys and API secrets. */
export function defaultBackupDir(): string {
  return path.join(os.homedir(), '.opnsense-mcp', 'backups');
}

export class BackupManager {
  private backupDir: string;

  constructor(private client: OPNSenseAPIClient, backupPath?: string) {
    this.backupDir = backupPath ? path.resolve(backupPath) : defaultBackupDir();
  }

  /** Firewall config history, newest first. */
  async listRevisions(): Promise<FirewallConfigRevision[]> {
    const res = await this.client.get<any>('/core/backup/backups/this');
    const items = Array.isArray(res?.items) ? res.items : [];
    return items.map((i: any) => ({
      id: i.id,
      time: i.time_iso ?? '',
      description: i.description ?? '',
      username: i.username ?? '',
      size: Number(i.filesize ?? 0),
    }));
  }

  /**
   * What changed between two config history revisions (#33), as `diff -u`
   * lines, oldest first. The newest revision is the configuration in use.
   * Without `from`, the revision before `to`; without `to`, the newest. Values
   * of secret fields are blanked, and at most `limit` lines are returned.
   */
  async diffRevisions(opts: { from?: string; to?: string; limit?: number } = {}): Promise<{ from: FirewallConfigRevision; to: FirewallConfigRevision; changed: number; lines: string[]; truncated: boolean; redacted: number }> {
    const revisions = await this.listRevisions();
    if (revisions.length < 2) throw new Error('The config history has fewer than two revisions: there is nothing to compare');
    const find = (id: string) => {
      const r = revisions.find(x => x.id === id || x.id === `config-${id}.xml`);
      if (!r) throw new Error(`No revision "${id}". The newest: ${revisions.slice(0, 5).map(x => `${x.id} (${x.time}: ${x.description})`).join(', ')}`);
      return r;
    };
    const to = opts.to ? find(opts.to) : revisions[0];
    const from = opts.from ? find(opts.from) : revisions[revisions.indexOf(to) + 1];
    if (!from) throw new Error(`${to.id} is the oldest revision: give from`);
    const [older, newer] = Number(from.id.replace(/\D+/g, '')) <= Number(to.id.replace(/\D+/g, '')) ? [from, to] : [to, from];
    // OPNsense: diff -u <backup2> <backup1>, HTML-escaped
    const res = await this.client.get<any>(`/core/backup/diff/this/${encodeURIComponent(newer.id)}/${encodeURIComponent(older.id)}`);
    const unescape = (s: string) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&amp;/g, '&');
    const { lines, redacted } = redactConfigDiff((Array.isArray(res?.items) ? res.items : []).map((l: unknown) => unescape(String(l))));
    const limit = Math.max(1, Math.trunc(opts.limit ?? 400));
    const changed = lines.filter((l: string) => /^[-+](?![-+]{2} )/.test(l)).length;
    return { from: older, to: newer, changed, lines: lines.slice(0, limit), truncated: lines.length > limit, redacted };
  }

  /** Copies saved on this machine by createBackup(), newest first. */
  listLocal(): LocalBackup[] {
    if (!fs.existsSync(this.backupDir)) return [];
    return fs.readdirSync(this.backupDir)
      .filter(f => f.endsWith('.xml'))
      .map(f => {
        const p = path.join(this.backupDir, f);
        const st = fs.statSync(p);
        const metaPath = p.replace(/\.xml$/, '.json');
        let description: string | undefined;
        try { description = JSON.parse(fs.readFileSync(metaPath, 'utf8')).description; } catch { /* no metadata */ }
        return { id: f.replace(/\.xml$/, ''), path: p, time: st.mtime.toISOString(), size: st.size, description };
      })
      .sort((a, b) => b.time.localeCompare(a.time));
  }

  /** Download the current configuration and keep it locally (dir 0700, files 0600). */
  async createBackup(options: { description?: string } = {}): Promise<LocalBackup> {
    const config = await this.client.get<any>('/core/backup/download/this');
    if (typeof config !== 'string' || !config.includes('<opnsense>')) {
      throw new Error('Downloaded configuration is not an OPNsense config.xml');
    }
    fs.mkdirSync(this.backupDir, { recursive: true, mode: 0o700 });
    const time = new Date();
    const id = `opnsense-config-${time.toISOString().replace(/[:.]/g, '-')}`;
    const file = path.join(this.backupDir, `${id}.xml`);
    fs.writeFileSync(file, config, { mode: 0o600 });
    if (options.description) {
      fs.writeFileSync(file.replace(/\.xml$/, '.json'),
        JSON.stringify({ description: options.description, time: time.toISOString() }), { mode: 0o600 });
    }
    return { id, path: file, time: time.toISOString(), size: Buffer.byteLength(config), description: options.description };
  }

  /**
   * Revert the firewall to a config-history revision. This rewrites
   * config.xml only: running services keep their current settings until they
   * are reconfigured (or the firewall is rebooted).
   */
  async revertToRevision(id: string): Promise<{ reverted: FirewallConfigRevision; dryRun?: boolean }> {
    if (!REVISION_ID.test(id)) {
      throw new Error(`'${id}' is not a config history id (expected e.g. config-1796493216.16.xml; see list_backups)`);
    }
    const revision = (await this.listRevisions()).find(r => r.id === id);
    if (!revision) throw new Error(`No config history entry ${id} on the firewall`);
    const res = await this.client.post<any>(`/core/backup/revert_backup/${encodeURIComponent(id)}`, {});
    if (res?.dryRun) return { reverted: revision, dryRun: true };
    if (res?.status !== 'reverted') {
      throw new Error(`Revert to ${id} failed: ${JSON.stringify(res)}`);
    }
    return { reverted: revision };
  }
}

export default BackupManager;
