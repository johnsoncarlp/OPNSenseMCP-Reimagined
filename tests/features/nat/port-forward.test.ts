// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import nat from '../../../src/features/nat.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const A = '11111111-2222-4333-8444-555555555555', B = '11111111-2222-4333-8444-666666666666';

function setup() {
  const sent: any[] = [];
  const h = featureHarness(nat, { api: {
    'GET /firewall/d_nat/search_rule': { rows: [] },
    'GET /firewall/source_nat/search_rule': { rows: [{ uuid: A, description: 'a' }, { uuid: B, description: 'b' }] },
    'POST /firewall/d_nat/add_rule': (b: any) => { sent.push(b.rule); return { result: 'saved', uuid: A }; },
    'POST /firewall/d_nat/apply': { status: 'ok' }, 'POST /firewall/source_nat/apply': { status: 'ok' },
    [`POST /firewall/source_nat/del_rule/${A}`]: { result: 'deleted' }, [`POST /firewall/source_nat/del_rule/${B}`]: { result: 'deleted' },
  } });
  return { ...h, sent };
}
const forward = { interface: 'wan', protocol: 'tcp', destination_port: '443', target: '192.0.2.10' };

describe('nat_create_port_forward', () => {
  it('says whether the traffic is let in, and sends it', async () => {
    const t = setup();
    expect(await t.text('nat_create_port_forward', forward)).toMatch(/NOT let in by this rule/);
    expect(await t.text('nat_create_port_forward', { ...forward, allow_traffic: true })).toMatch(/is let in without a firewall rule/);
    expect(t.sent.map(r => r.pass)).toEqual(['', 'pass']);
  });

  it('uses the first port of a range inside (#261)', async () => {
    const t = setup();
    await t.call('nat_create_port_forward', { ...forward, destination_port: '8000-8010' });
    await t.call('nat_create_port_forward', { ...forward, destination_port: '8000-8010', local_port: '9000' });
    expect(t.sent.map(r => r['local-port'])).toEqual(['8000', '9000']);
    expect(await t.text('nat_create_port_forward', { ...forward, local_port: '9000-9010' })).toMatch(/first internal port only \(9000\)/);
  });
});

it('nat_delete_outbound_rule deletes the rule with the uuid, whatever the description says', async () => {
  const t = setup();
  await t.call('nat_delete_outbound_rule', { uuid: A, description: 'b' });
  expect(t.requests.filter(r => r.path.includes('/del_rule/')).map(r => r.path)).toEqual([`/firewall/source_nat/del_rule/${A}`]);
});

it('nat_apply_changes applies, and says when that fails or when there is nothing to apply', async () => {
  const t = setup();
  await t.call('nat_apply_changes');
  expect(t.requests.filter(r => r.method === 'POST').map(r => r.path)).toEqual(expect.arrayContaining(['/firewall/source_nat/apply']));
  const failing = featureHarness(nat, { api: { 'GET /firewall/source_nat/search_rule': { rows: [] }, 'POST /firewall/source_nat/apply': { status: 'failed' } } });
  expect(await failing.text('nat_apply_changes')).toMatch(/did not apply/);
  expect(await featureHarness(nat).text('nat_apply_changes')).toMatch(/Nothing to apply/);
});
