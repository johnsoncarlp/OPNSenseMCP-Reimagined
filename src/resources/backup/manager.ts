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
import { OPNSenseAPIClient, OPNSenseAPIError } from '../../api/client.js';

/** Config tags whose values are secrets: password hashes, keys, shared secrets, credentials. */
const SECRET_TAG = /pass|pw$|pwd|secret|key|token|priv|prv|psk|seed|otp|community|trapstring|hash|bcrypt|hmac|cred|^tls$/i;
/** Names that match the above but hold no secret: ACL privileges, interface and Unbound options. */
const NOT_SECRET = /^(priv|blockpriv|privateaddress|privatedomain|no_private_reverse)$/i;
const isSecret = (name: string) => SECRET_TAG.test(name) && !NOT_SECRET.test(name);
/** One XML tag: closing, opening or self-closing, with or without attributes. */
const TAG = /<(\/?)([A-Za-z_][\w.:-]*)(?:\s[^<>]*)?(\/?)>/g;

/**
 * Blank secret values in `diff -u` lines of config.xml.
 *
 * Each hunk is read twice, once as the old file (context and `-` lines) and
 * once as the new one (context and `+` lines). Inside a secret element
 * everything up to its closing tag is blanked, whatever it holds: lines of a
 * PEM key, CDATA, attributes or tags. A hunk can start inside a value, so
 * text before the first tag of a side is blanked when that tag closes a secret
 * element, and so is every line of a side that has no tag at all.
 */
export function redactConfigDiff(lines: string[]): { lines: string[]; redacted: number } {
  // Character ranges to blank, per line; a context line collects both sides.
  const blank: [number, number][][] = lines.map(() => []);
  const hunks: number[][] = [[]]; // lines before the first @@ count as one
  lines.forEach((line, i) => {
    if (/^@@/.test(line)) hunks.push([]);
    // File headers come only before the first hunk; inside one, '--- x' is a removed line.
    else if (!(hunks.length === 1 && /^(--- |\+\+\+ )/.test(line)) && !line.startsWith('\\')) hunks[hunks.length - 1].push(i);
  });
  for (const hunk of hunks) {
    for (const side of ['-', '+']) {
      // A line of the other side is skipped; anything else, marked or not, belongs to both.
      const own = hunk.filter(i => lines[i][0] !== (side === '-' ? '+' : '-'));
      let inside: string | null = null;
      let openedAt = -1;  // the line of the open secret element's opening tag
      let valued = false; // text seen inside the open secret element
      let since: [number, number, number][] = []; // text outside a secret since the last tag
      let tagged = false;
      // The secret element that the last tag closed: a value may hold its own closing tag.
      let closed: { name: string; i: number; start: number; end: number } | null = null;
      const text = (i: number, from: number, to: number) => {
        if (to <= from || !lines[i].slice(from, to).trim()) return;
        if (inside) { blank[i].push([from, to]); valued = true; }
        else since.push([i, from, to]);
      };
      for (const i of own) {
        const line = lines[i];
        const at0 = /^[-+ ]/.test(line) ? 1 : 0;
        let at = at0;
        for (const m of line.slice(at0).matchAll(TAG)) {
          const start = at0 + m.index!, end = start + m[0].length;
          const [, close, name] = m;
          const self = m[0].endsWith('/>');
          text(i, at, start);
          if (inside) {
            if (close && name === inside) {
              closed = { name, i, start, end }; inside = null; tagged = true; since = []; at = end;
              // OPNsense writes one element per line: text after a secret's closing tag is
              // more of the value.
              if (line.slice(end).trim()) { blank[i].push([end, line.length]); at = line.length; break; }
              continue;
            }
            // A tag on a later line before any text: a container, and its children decide.
            else if (!close && !valued && i !== openedAt) inside = null;
            else { text(i, start, end); at = end; continue; }
          } else if (close && isSecret(name)) {
            // Text that ends with a secret's closing tag is its value: the hunk started
            // inside it, or the value held its own closing tag.
            for (const [j, a, b] of since) blank[j].push([a, b]);
            if (closed?.name === name) blank[closed.i].push([closed.start, closed.end]);
          }
          closed = null;
          if (!inside && !close && !self && isSecret(name)) { inside = name; openedAt = i; valued = false; }
          tagged = true; since = [];
          at = end;
        }
        text(i, at, line.length);
      }
      // A side with no tag in this hunk is the middle of a value: a key body.
      if (!tagged) for (const [j, a, b] of since) blank[j].push([a, b]);
    }
  }
  let redacted = 0;
  const out = lines.map((line, i) => {
    if (!blank[i].length) return line;
    redacted++;
    const ranges = blank[i].sort((a, b) => a[0] - b[0]);
    let res = '', at = 0;
    for (const [a, b] of ranges) {
      if (b <= at) continue;
      const from = Math.max(a, at);
      const lead = line.slice(from, b).match(/^\s*/)![0];
      res += line.slice(at, from) + (res.endsWith('[REDACTED]') && from === at ? '' : lead + '[REDACTED]');
      at = b;
    }
    return res + line.slice(at);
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
    let res: any;
    try {
      res = await this.client.get<any>('/core/backup/backups/this');
    } catch (error) {
      // A user from create-api-user.mjs --role has it only for admin or with --config-history (#226).
      if (error instanceof OPNSenseAPIError && error.statusCode === 403) {
        throw new OPNSenseAPIError('The API user lacks the privilege "Diagnostics: Configuration History", which the config history needs. '
          + 'It also allows downloading the whole configuration, so create-api-user.mjs --role gives it only to admin, or with --config-history.', 403);
      }
      throw error;
    }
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
    // OPNsense fills only one side when both are the same, so the diff would read "no changes" (#228).
    if (from === to) throw new Error(`from and to are both ${to.id}: give two different revisions`);
    // OPNsense lists the newest first. Not by id: config-1797907102.4342 is older than
    // config-1797907103.131, but has more digits.
    const [older, newer] = revisions.indexOf(from) >= revisions.indexOf(to) ? [from, to] : [to, from];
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
