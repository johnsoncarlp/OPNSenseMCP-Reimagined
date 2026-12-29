// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// NAT on releases whose NAT lives outside the MVC API (OPNsense before 26.1 for
// port forwards and GUI outbound rules, before 26.1.11 for the outbound NAT mode).
//
// Reads come from the config backup API (core/backup/download/this, no SSH);
// over SSH (`cat /conf/config.xml`) only if that API is refused.
// Writes need SSH: a PHP helper (nat-legacy-script.ts) runs on the firewall
// and makes the change with OPNsense's own write_config() and
// filter_configure(), exactly as the GUI's firewall_nat*.php pages do. That
// keeps config.xml written by OPNsense itself, with its revision history.
import { parseStringPromise } from 'xml2js';
import { OPNSenseAPIClient } from '../../api/client.js';
import type SSHExecutor from '../ssh/executor.js';
import { LEGACY_NAT_PHP } from './nat-legacy-script.js';

export type LegacyNatMode = 'automatic' | 'hybrid' | 'advanced' | 'disabled';

export interface LegacyRuleBase {
  id: string;            // "#<position>": legacy rules have no uuid
  enabled: boolean;
  interface: string;
  description: string;
  log: boolean;
}
export interface LegacyPortForward extends LegacyRuleBase {
  protocol: string;
  source_net: string;
  source_port: string;
  destination_net: string;
  destination_port: string;
  target: string;
  local_port: string;
  nordr: boolean;
}
export interface LegacyOutbound extends LegacyRuleBase {
  source_net: string;
  source_port: string;
  destination_net: string;
  destination_port: string;
  target: string;
  nonat: boolean;
}

/** A manual outbound rule of the source NAT model (OPNsense/Firewall/Filter/snatrules), by uuid. */
export interface ModelOutbound {
  uuid: string;
  enabled: boolean;
  interface: string;
  source_net: string;
  source_port: string;
  destination_net: string;
  destination_port: string;
  target: string;
  nonat: boolean;
  log: boolean;
  description: string;
}

export interface LegacyNatConfig {
  mode: LegacyNatMode | null;
  portForwards: LegacyPortForward[];
  outbound: LegacyOutbound[];
  /** The source NAT model's manual rules (26.x), which its API hides in automatic and disabled mode. */
  modelOutbound: ModelOutbound[];
}

const list = (v: any): any[] => (v === undefined || v === null || v === '' ? [] : Array.isArray(v) ? v : [v]);
const set = (v: any): boolean => v !== undefined && v !== null && String(v).trim() !== '0';
const text = (v: any): string => (v === undefined || v === null || typeof v === 'object' ? '' : String(v));

/** "any", "!10.0.0.0/8", "wanip", ... from a legacy <source>/<destination> element. */
export function legacyAddress(a: any): string {
  if (!a || typeof a !== 'object') return 'any';
  const not = set(a.not) ? '!' : '';
  if (a.any !== undefined) return `${not}any`;
  return not + (text(a.network) || text(a.address) || 'any');
}

/** The NAT part of a parsed config.xml. Exported for tests. */
export function legacyNatFromConfig(opnsense: any): LegacyNatConfig {
  const nat = opnsense?.nat ?? {};
  const mode = text(nat.outbound?.mode) as LegacyNatMode;
  return {
    mode: mode || null,
    portForwards: list(nat.rule).map((r: any, i: number) => ({
      id: `#${i}`, enabled: !set(r.disabled), interface: text(r.interface), description: text(r.descr),
      log: set(r.log), protocol: text(r.protocol) || 'any', nordr: set(r.nordr),
      source_net: legacyAddress(r.source), source_port: text(r.source?.port),
      destination_net: legacyAddress(r.destination), destination_port: text(r.destination?.port),
      target: text(r.target), local_port: text(r['local-port']),
    })),
    outbound: list(nat.outbound?.rule).map((r: any, i: number) => ({
      id: `#${i}`, enabled: !set(r.disabled), interface: text(r.interface), description: text(r.descr),
      log: set(r.log), nonat: set(r.nonat),
      source_net: legacyAddress(r.source), source_port: text(r.sourceport),
      destination_net: legacyAddress(r.destination), destination_port: text(r.dstport),
      target: text(r.target),
    })),
    modelOutbound: [],
  };
}

/** Manual rules of the source NAT model, from parsed `<snatrules>` with attributes (`$`) kept. */
export function modelOutboundFromConfig(snatrules: any): ModelOutbound[] {
  const neg = (not: any, v: string) => (set(not) && v ? `!${v}` : v);
  return list(snatrules?.rule).filter((r: any) => r?.$?.uuid).map((r: any) => ({
    uuid: r.$.uuid, enabled: set(r.enabled), interface: text(r.interface),
    source_net: neg(r.source_not, text(r.source_net)), source_port: text(r.source_port),
    destination_net: neg(r.destination_not, text(r.destination_net)), destination_port: text(r.destination_port),
    target: text(r.target), nonat: set(r.nonat), log: set(r.log), description: text(r.description),
  }));
}

export type LegacyNatRequest =
  | { op: 'set_mode'; mode: LegacyNatMode }
  | { op: 'add_pf'; interface: string; protocol: string; destination_port: string; target: string;
      local_port?: string; pass?: boolean; destination?: string; source?: string; descr: string; disabled?: boolean; log?: boolean }
  | { op: 'del_pf'; id: string }
  | { op: 'add_out'; interface: string; source: string; destination?: string; target?: string;
      nonat?: boolean; descr: string; disabled?: boolean; log?: boolean }
  | { op: 'del_out'; id: string };

/** The script sent to `php` for one request. Exported for tests. */
export function legacyNatScript(req: LegacyNatRequest): string {
  return LEGACY_NAT_PHP.replace("'MCP_REQUEST'", `'${Buffer.from(JSON.stringify(req)).toString('base64')}'`);
}

export class LegacyNat {
  constructor(private client: OPNSenseAPIClient, private ssh: SSHExecutor | null) {}

  /** NAT config from config.xml: backup API first, SSH if the API is refused. */
  async read(): Promise<LegacyNatConfig> {
    let xml: string | null = null;
    let apiError: unknown = null;
    try {
      xml = (await this.client.getBinary('/core/backup/download/this')).toString('utf8');
      if (!xml.includes('<opnsense')) { apiError = new Error('backup API did not return config.xml'); xml = null; }
    } catch (e) { apiError = e; }
    if (xml === null && this.ssh) {
      const r = await this.ssh.execute('cat /conf/config.xml');
      if (r.success) xml = r.stdout;
    }
    if (xml === null) {
      throw new Error('Cannot read the NAT configuration: this release keeps it outside the NAT API, ' +
        `the config backup API refused (${(apiError as any)?.message ?? apiError}) and SSH is not configured. ` +
        'Give the API key the "Diagnostics: Configuration History" privilege, or configure SSH.', { cause: apiError });
    }
    const parsed = await parseStringPromise(xml, { explicitArray: false, ignoreAttrs: true });
    const config = legacyNatFromConfig(parsed?.opnsense ?? parsed);
    // The model's rules are identified by their uuid attribute, so parse that part with attributes.
    const snat = xml.match(/<snatrules>[\s\S]*?<\/snatrules>/);
    if (snat) {
      const s = await parseStringPromise(snat[0], { explicitArray: false, attrkey: '$' });
      config.modelOutbound = modelOutboundFromConfig(s?.snatrules);
    }
    return config;
  }

  /** Run one change on the firewall. Returns the helper's answer, or { dryRun: true }. */
  async write(req: LegacyNatRequest, what: string): Promise<{ ok: true; id?: string; dryRun?: boolean }> {
    if (!this.ssh) {
      throw new Error(`${what} needs SSH on this OPNsense release (the API offers it from ` +
        `${req.op === 'set_mode' ? '26.1.11' : '26.1'}): set OPNSENSE_SSH_HOST, OPNSENSE_SSH_USERNAME and ` +
        'OPNSENSE_SSH_KEY_PATH (or OPNSENSE_SSH_PASSWORD).');
    }
    const r = await this.ssh.runScript('/usr/local/bin/php', legacyNatScript(req), { mutating: true, timeout: 90000 });
    if (r.stdout.startsWith('DRY RUN')) return { ok: true, dryRun: true };
    if (!r.success && !r.stdout) throw new Error(`${what} failed: ${r.stderr || `exit ${r.exitCode}`}`);
    let answer: any;
    try { answer = JSON.parse(r.stdout.split('\n').filter(Boolean).pop() ?? ''); }
    catch { throw new Error(`${what}: unexpected answer from the firewall: ${(r.stdout || r.stderr).slice(0, 300)}`); }
    if (!answer?.ok) throw new Error(`${what} refused: ${answer?.error ?? 'unknown error'}`);
    return answer;
  }
}
