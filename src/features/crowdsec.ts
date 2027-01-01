// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

// Tools: CrowdSec (os-crowdsec plugin): status, alerts and active decisions.
import { CrowdSecResource } from '../resources/services/crowdsec/crowdsec.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'crowdsec',
  title: 'CrowdSec (os-crowdsec plugin)',
  plugins: {
    'os-crowdsec': '/crowdsec/version/get',
  },
  resources: ({ client }) => ({ crowdsec: new CrowdSecResource(client) }),
  tools: [
    {
      name: 'get_crowdsec_status',
      description: 'CrowdSec state: whether the service runs, its version, and the machines (agents) and bouncers registered with the local API, with when each was last seen.',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { plugin: 'os-crowdsec' },
      json: ({ res }) => res.crowdsec.status(),
    },
    {
      name: 'list_crowdsec_alerts',
      description: 'CrowdSec alerts, newest first: what they are about (scope:value), the scenario that fired, country, AS, the decisions they led to, and when. The detections behind blocked addresses.',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Only alerts with this text in any column: address, scenario, country, AS' },
          limit: { type: 'number', description: 'Alerts to return (default 50, max 500)' }
        }
      },
      writes: 'none',
      requires: { plugin: 'os-crowdsec' },
      json: ({ res, args }) => res.crowdsec.alerts((args.search as string) || '', args.limit),
    },
    {
      name: 'list_crowdsec_decisions',
      description: 'Active CrowdSec decisions (bans and other actions): what each applies to (scope:value), its origin, scenario, action, time left and the alert behind it. Expired decisions are not listed.',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Only decisions with this text in any column: address, scenario, origin, action' },
          limit: { type: 'number', description: 'Decisions to return (default 50, max 500)' }
        }
      },
      writes: 'none',
      requires: { plugin: 'os-crowdsec' },
      json: ({ res, args }) => res.crowdsec.decisions((args.search as string) || '', args.limit),
    },
  ],
});
