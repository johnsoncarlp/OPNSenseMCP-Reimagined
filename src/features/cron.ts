// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

// Tools: cron jobs.
import { CronResource } from '../resources/services/cron/jobs.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'cron',
  title: 'Cron',
  resources: ({ client }) => ({ cron: new CronResource(client) }),
  tools: [
    {
      name: 'list_cron_jobs',
      description: 'Cron jobs: when each runs (minutes hours days months weekdays), as which user, which configd action with which parameters, and whether it is enabled.',
      inputSchema: {
        type: 'object',
        properties: { search: { type: 'string', description: 'Only jobs with this text in any column: action, description, origin' } }
      },
      writes: 'none',
      requires: { minVersion: '19.7' },  // cron/settings/searchJobs
      json: ({ res, args }) => res.cron.listJobs((args.search as string) || ''),
    },
  ],
});
