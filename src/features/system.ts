// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Tools: System health and services.
import { SystemResource } from '../resources/diagnostics/system.js';
import { defineFeature, required } from './define.js';

export default defineFeature({
  name: 'system',
  title: 'System health and services',
  resources: ({ client }) => ({ system: new SystemResource(client) }),
  tools: [
    {
      name: 'get_system_status',
      description: 'State of the firewall itself: versions, uptime, load, memory, swap, disks, temperatures, network buffers and the alerts of the GUI. A part that cannot be read is listed under `unavailable`.',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '24.7' },
      json: ({ res }) => res.system.status(),
    },
    {
      name: 'get_top_processes',
      description: 'The busiest processes and threads now, as `top` sorts them (by CPU), with its summary lines',
      inputSchema: {
        type: 'object',
        properties: { limit: { type: 'number', description: 'Processes to return (default 15, max 200)' } },
      },
      writes: 'none',
      requires: { minVersion: '24.7' },
      json: ({ res, args }) => res.system.processes((args.limit as number) || undefined),
    },
    {
      name: 'get_system_health',
      description: 'History of one value: CPU, memory, states, temperature, traffic or packets per interface, gateway quality. Lowest, average, highest and up to 48 points. Without `report` it lists the reports.',
      inputSchema: {
        type: 'object',
        properties: {
          report: { type: 'string', description: 'Report name from the list, e.g. processor-system' },
          hours: { type: 'number', description: 'How far back (default 24). Longer periods have a coarser resolution.' },
        },
      },
      writes: 'none',
      requires: { minVersion: '24.7' },
      json: async ({ res, args }) => (args.report
        ? res.system.health(args.report as string, (args.hours as number) || undefined)
        : res.system.healthReports()),
    },
    {
      name: 'list_services',
      description: 'Every service with whether it is running, those of plugins included',
      inputSchema: {
        type: 'object',
        properties: { running: { type: 'boolean', description: 'true: only running ones, false: only stopped ones' } },
      },
      writes: 'none',
      requires: { minVersion: '23.1.5' },
      json: ({ res, args }) => res.system.services(typeof args.running === 'boolean' ? args.running : undefined),
    },
    {
      name: 'control_service',
      description: 'Start, stop or restart a service, for example one an update left running on its old version. Waits until list_services shows the new state. The web interface and configd are refused: they carry the API. Stopping a locked service, syslog-ng (the logs) or openssh (the SSH fallback) is refused too; restarting them is allowed.',
      inputSchema: {
        type: 'object',
        properties: {
          service: { type: 'string', description: 'The id from list_services, such as unbound or openvpn/1' },
          action: { type: 'string', enum: ['start', 'stop', 'restart'] },
        },
        required: ['service', 'action'],
      },
      writes: 'firewall',
      level: 'operate',
      requires: { minVersion: '23.1.5' },  // core/service
      json: ({ res, args }) => res.system.control( required(args, 'service'), required(args, 'action') as 'start' | 'stop' | 'restart'),
    },
  ],
});
