// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

// Cron jobs (System: Settings: Cron): cron/settings/searchJobs. Reads only.
import { OPNSenseAPIClient } from '../../../api/client.js';

export interface CronJob {
  uuid: string;
  enabled: boolean;
  /** `minutes hours days months weekdays`, as in a crontab; `*` for every. */
  schedule: string;
  /** The user the job runs as. */
  user: string;
  /** The configd action the job runs, by its description. */
  command: string;
  parameters: string;
  description: string;
  /** Where the job comes from: the GUI, or the service that registered it. */
  origin: string;
}

function rowsOf(res: unknown): any[] {
  const rows = (res as { rows?: unknown } | null)?.rows;
  return Array.isArray(rows) ? rows : [];
}

export class CronResource {
  constructor(private client: OPNSenseAPIClient) {}

  async listJobs(search = ''): Promise<CronJob[]> {
    const res = await this.client.search('/cron/settings/searchJobs', { current: 1, rowCount: -1, searchPhrase: search });
    return rowsOf(res).map(r => ({
      uuid: r.uuid,
      enabled: r.enabled === '1',
      schedule: [r.minutes, r.hours, r.days, r.months, r.weekdays].map(f => (f === '' || f === undefined ? '*' : f)).join(' '),
      user: r.who ?? '',
      command: r['%command'] || r.command || '',
      parameters: r.parameters ?? '',
      description: r.description ?? '',
      origin: r.origin ?? '',
    }));
  }
}
