// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Tools: Log files.
import { LogFilesResource, SEVERITIES, type LogQuery } from '../resources/diagnostics/log-files.js';
import { defineFeature, required } from './define.js';

export default defineFeature({
  name: 'logs',
  title: 'Log files',
  resources: ({ client }) => ({ logs: new LogFilesResource(client) }),
  tools: [
    {
      name: 'read_log',
      description: "Read one of OPNsense's log files, newest line first (System > Log Files in the GUI). For passed and blocked packets use get_firewall_log.",
      inputSchema: {
        type: 'object',
        properties: {
          log: {
            type: 'string',
            description: 'system (general), audit (logins and configuration changes), configd (backend), lighttpd (web GUI), boot, gateways, routing, ' +
              'resolver (Unbound), dnsmasq, kea, dhcpd, dhcrelay, ntpd, firewall, wireguard, openvpn, ipsec, ppp, portalauth, suricata, monit, pkg (updates), ' +
              "hostwatch (25.7 and later); or module/name for a plugin's log",
          },
          search: { type: 'string', description: 'Only lines with all these words, in any order, case-insensitive' },
          severity: { type: 'string', enum: [...SEVERITIES], description: 'This severity and more severe ones, e.g. Warning' },
          hours: { type: 'number', description: 'Only the last this many hours' },
          limit: { type: 'number', description: 'Lines to return (default 100, max 1000)' },
        },
        required: ['log'],
      },
      writes: 'none',
      requires: { minVersion: '20.1' },
      json: async ({ res, args }) => res.logs.read({ ...args, log: required(args, 'log') } as LogQuery),
    },
  ],
});
