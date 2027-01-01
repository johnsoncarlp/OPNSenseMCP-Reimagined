// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

// CrowdSec (os-crowdsec plugin): service state, version, machines, bouncers,
// alerts and active decisions. Reads only: crowdsec/service/status,
// crowdsec/version/get and crowdsec/{machines,bouncers,alerts,decisions}/search.
import { OPNSenseAPIClient } from '../../../api/client.js';

export interface CrowdSecAlert {
  id: number | string;
  /** What the alert is about, as `scope:value`, e.g. `Ip:192.0.2.1`. */
  target: string;
  /** The scenario that fired. */
  scenario: string;
  country: string;
  asName: string;
  /** Decisions of the alert as `type:count`, e.g. `ban:1`. */
  decisions: string;
  created: string;
}

export interface CrowdSecDecision {
  id: number | string;
  /** Where it came from: crowdsec, cscli, a blocklist. */
  origin: string;
  /** What it applies to, as `scope:value`. */
  target: string;
  scenario: string;
  /** ban, captcha, ... */
  action: string;
  country: string;
  asName: string;
  events: number | string;
  /** Time left, as CrowdSec prints it, e.g. `3h59m`. */
  expires: string;
  alertId: number | string;
}

export interface CrowdSecLimited<T> {
  /** Matches of the search. */
  total: number;
  /** Entries in this answer, newest first. */
  returned: number;
  items: T[];
}

const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 500;

/** A search with no matches answers `rows: []`; an error answers `message` and no rows. */
function rowsOf(res: unknown): any[] {
  const rows = (res as { rows?: unknown } | null)?.rows;
  return Array.isArray(rows) ? rows : [];
}

/** The plugin's own error ("unable to retrieve data"), when it answered one instead of rows. */
function problemOf(res: unknown): string | null {
  const r = res as { rows?: unknown; message?: unknown } | null;
  return !Array.isArray(r?.rows) && typeof r?.message === 'string' ? r.message : null;
}

/** Rows, or an error that says what the plugin answered: an empty list would read as "none". */
function rowsOrThrow(what: string, res: unknown): any[] {
  const problem = problemOf(res);
  if (problem) throw new Error(`CrowdSec ${what}: ${problem}`);
  return rowsOf(res);
}

export function clampLimit(limit: unknown): number {
  const n = Number(limit);
  return Number.isFinite(n) && n >= 1 ? Math.min(Math.floor(n), MAX_LIMIT) : DEFAULT_LIMIT;
}

export class CrowdSecResource {
  constructor(private client: OPNSenseAPIClient) {}

  async status() {
    const [service, version, machines, bouncers] = await Promise.all([
      this.client.get<any>('/crowdsec/service/status'),
      this.client.get<any>('/crowdsec/version/get'),
      this.client.search('/crowdsec/machines/search'),
      this.client.search('/crowdsec/bouncers/search'),
    ]);
    // The lists of machines and bouncers come from the local API: on a firewall that uses another one, the plugin answers an error.
    const notes = [['machines', machines], ['bouncers', bouncers]].flatMap(([what, res]) => {
      const problem = problemOf(res);
      return problem ? [`${what}: ${problem}`] : [];
    });
    return {
      service: service?.status ?? service?.response ?? null,
      version: typeof version === 'string' ? version.trim() : (version?.version ?? version?.response ?? null),
      machines: rowsOf(machines).map(r => ({
        name: r.name, version: r.version ?? '', validated: r.validated === true || r.validated === '1',
        lastSeen: r.last_seen ?? '', os: r.os ?? '',
      })),
      bouncers: rowsOf(bouncers).map(r => ({
        name: r.name, type: r.type ?? '', version: r.version ?? '', valid: r.valid === true || r.valid === '1',
        lastSeen: r.last_seen ?? '',
      })),
      ...(notes.length ? { notes } : {}),
    };
  }

  async alerts(search = '', limit?: unknown): Promise<CrowdSecLimited<CrowdSecAlert>> {
    const res = await this.client.search('/crowdsec/alerts/search', { current: 1, rowCount: -1, searchPhrase: search });
    const all = rowsOrThrow('alerts', res).map<CrowdSecAlert>(r => ({
      id: r.id, target: r.value ?? '', scenario: r.reason ?? '', country: r.country ?? '', asName: r.as ?? '',
      decisions: r.decisions ?? '', created: r.created ?? '',
    })).sort((a, b) => String(b.created).localeCompare(String(a.created)));
    const items = all.slice(0, clampLimit(limit));
    return { total: all.length, returned: items.length, items };
  }

  async decisions(search = '', limit?: unknown): Promise<CrowdSecLimited<CrowdSecDecision>> {
    const res = await this.client.search('/crowdsec/decisions/search', { current: 1, rowCount: -1, searchPhrase: search });
    const all = rowsOrThrow('decisions', res).map<CrowdSecDecision>(r => ({
      id: r.id, origin: r.source ?? '', target: r.scope_value ?? '', scenario: r.reason ?? '', action: r.action ?? '',
      country: r.country ?? '', asName: r.as ?? '', events: r.events_count ?? '', expires: r.expiration ?? '',
      alertId: r.alert_id,
    }));
    const items = all.slice(0, clampLimit(limit));
    return { total: all.length, returned: items.length, items };
  }
}
