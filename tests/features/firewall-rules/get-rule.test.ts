// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { it, expect } from '@jest/globals';
import rules from '../../../src/features/firewall-rules.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const uuid = '11111111-2222-3333-4444-555555555555';
const option = (selected: string[], all: string[]) => Object.fromEntries(all.map(k => [k, { value: k.toUpperCase(), selected: selected.includes(k) ? 1 : 0 }]));
const rule = {
  enabled: '1', sequence: '100', description: 'Allow HTTPS', source_not: '0', source_net: '192.0.2.0/24', source_port: '', destination_port: '443',
  action: option(['pass'], ['pass', 'block', 'reject']), interface: option(['lan', 'opt1'], ['lan', 'wan', 'opt1']),
  gateway: option([], ['WAN_GW']), categories: [],
};

it('get_firewall_rule returns the values that are set, and the whole model with raw', async () => {
  const fw = featureHarness(rules, { api: { [`GET /firewall/filter/getRule/${uuid}`]: { rule } } });
  expect(JSON.parse(await fw.text('get_firewall_rule', { uuid }))).toEqual({
    uuid, enabled: '1', sequence: '100', description: 'Allow HTTPS', source_not: '0', source_net: '192.0.2.0/24', destination_port: '443', action: 'pass', interface: 'lan,opt1',
  });
  expect(JSON.parse(await fw.text('get_firewall_rule', { uuid, raw: true }))).toEqual({ uuid, ...rule });
});
