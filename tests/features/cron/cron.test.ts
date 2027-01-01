// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

import { describe, it, expect } from '@jest/globals';
import cron from '../../../src/features/cron.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const job = (over: Record<string, unknown> = {}) => ({
  uuid: 'j1', origin: 'cron', enabled: '1', minutes: '0', hours: '3', days: '*', months: '*', weekdays: '*', who: 'root',
  command: 'system remote backup', '%command': 'Remote backup', parameters: '', description: 'Nightly backup', ...over,
});
const run = (rows: unknown[]) => featureHarness(cron, { readOnly: true, api: { 'GET /cron/settings/searchJobs': { rows } } });

describe('list_cron_jobs', () => {
  it('lists the jobs with their schedule as in a crontab', async () => {
    const fw = run([job(), job({ uuid: 'j2', enabled: '0', minutes: '*/5', hours: '', weekdays: '1-5', '%command': undefined, command: 'health', parameters: 'x y', description: '', origin: 'Unbound' })]);
    expect(JSON.parse(await fw.text('list_cron_jobs'))).toEqual([
      { uuid: 'j1', enabled: true, schedule: '0 3 * * *', user: 'root', command: 'Remote backup', parameters: '', description: 'Nightly backup', origin: 'cron' },
      { uuid: 'j2', enabled: false, schedule: '*/5 * * * 1-5', user: 'root', command: 'health', parameters: 'x y', description: '', origin: 'Unbound' },
    ]);
    expect(fw.requests).toHaveLength(1);
    expect(fw.requests[0].method).toBe('GET');
  });
  it('passes the search text on', async () => {
    const fw = run([job()]);
    await fw.text('list_cron_jobs', { search: 'backup' });
    expect(fw.requests[0].body).toMatchObject({ searchPhrase: 'backup' });
  });
  it('answers an empty list for no jobs, or an answer without rows', async () => {
    expect(JSON.parse(await run([]).text('list_cron_jobs'))).toEqual([]);
    const fw = featureHarness(cron, { readOnly: true, api: { 'GET /cron/settings/searchJobs': {} } });
    expect(JSON.parse(await fw.text('list_cron_jobs'))).toEqual([]);
  });
});
