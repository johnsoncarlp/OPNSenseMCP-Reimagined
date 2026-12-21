// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// OPNsense's log files, as System > Log Files shows them (diagnostics/log).
import { OPNSenseAPIClient } from '../../api/client.js';

/** Syslog severities, most severe first, as OPNsense names them. */
export const SEVERITIES = ['Emergency', 'Alert', 'Critical', 'Error', 'Warning', 'Notice', 'Informational', 'Debug'] as const;

export interface LogQuery {
  /** Log name (system, gateways, ...), or module/name for a plugin's log. */
  log: string;
  /** Only lines with all these words, case-insensitive. */
  search?: string;
  /** This severity and the more severe ones. */
  severity?: (typeof SEVERITIES)[number];
  /** Only the last this many hours. */
  hours?: number;
  /** Lines to return, newest first. Default 100, max 1000. */
  limit?: number;
}

const MAX_LINES = 1000;
// One path segment. `<module>/<name>/clear` would empty the log.
const NAME = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;

export class LogFilesResource {
  constructor(private client: OPNSenseAPIClient) {}

  /** Newest lines first, one text line per entry. */
  async read(q: LogQuery): Promise<{ log: string; returned: number; more: boolean; lines: string[]; note?: string }> {
    const parts = q.log.trim().split('/');
    const [module, name] = parts.length === 1 ? ['core', parts[0]] : parts;
    if (parts.length > 2 || !NAME.test(module) || !NAME.test(name)) {
      throw new Error(`"${q.log}" is not a log name. Give a name such as system, or module/name for a plugin's log.`);
    }
    const limit = Math.min(Math.max(Math.trunc(q.limit || 100), 1), MAX_LINES);
    const res: any = await this.client.post(`/diagnostics/log/${module}/${name}`, {
      current: 1,
      rowCount: limit,
      searchPhrase: q.search ?? '',
      ...(q.severity ? { severity: SEVERITIES.slice(0, SEVERITIES.indexOf(q.severity) + 1) } : {}),
      ...(q.hours ? { validFrom: Math.floor(Date.now() / 1000 - q.hours * 3600) } : {}),
    });
    const rows: any[] = Array.isArray(res?.rows) ? res.rows : [];
    return {
      log: `${module}/${name}`,
      returned: rows.length,
      // OPNsense stops counting one line after the last it returns.
      more: Number(res?.total_rows ?? res?.total ?? 0) > rows.length,
      lines: rows.map(LogFilesResource.toLine),
      ...(rows.length ? {} : { note: 'No lines. OPNsense answers the same when nothing matches, the log is empty or there is no log with this name.' }),
    };
  }

  private static toLine(r: any): string {
    const process = r.process_name ? `${r.process_name}${r.pid ? `[${r.pid}]` : ''}:` : '';
    return [r.timestamp, r.severity, process, String(r.line ?? '').trim()].filter(Boolean).join(' ');
  }
}
