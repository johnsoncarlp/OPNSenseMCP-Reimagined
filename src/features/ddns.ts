// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

// Tools: Dynamic DNS accounts (os-ddclient plugin).
import { DdnsResource } from '../resources/services/ddns/accounts.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'ddns',
  title: 'Dynamic DNS (os-ddclient plugin)',
  plugins: {
    'os-ddclient': '/dyndns/settings/get',
  },
  resources: ({ client }) => ({ ddns: new DdnsResource(client) }),
  tools: [
    {
      name: 'list_ddns_accounts',
      description: 'Dynamic DNS accounts: provider, host names, interface, whether each is enabled, the address the last update sent and when. Never the user name or password.',
      inputSchema: {
        type: 'object',
        properties: { search: { type: 'string', description: 'Only accounts with this text in any column: provider, host name, description' } }
      },
      writes: 'none',
      requires: { plugin: 'os-ddclient' },
      json: ({ res, args }) => res.ddns.listAccounts((args.search as string) || ''),
    },
  ],
});
