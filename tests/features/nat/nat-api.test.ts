// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { NatApiResource } from '../../../src/resources/firewall/nat-api.js';
import { NATResource } from '../../../src/resources/firewall/nat.js';

const MANUAL = '8a9bd6ee-cd66-4af2-95dd-4f7e965d1bfd';
const outboundRows = [
  { uuid: MANUAL, enabled: '1', nonat: '0', interface: 'wan', '%interface': 'Uplink', source_net: 'lan', source_not: '0',
    destination_net: 'any', destination_not: '0', target: '', log: '0', description: 'lan out' },
  { uuid: 'a1b2c3d4e5f6', enabled: '1', nonat: '0', interface: 'wan', source_net: '192.0.2.0/24', description: 'Auto created rule' },
];
const forwardRows = [
  { uuid: 'automatic_captiveportal_1', disabled: '0', interface: 'opt9', protocol: 'tcp', 'destination.port': '80',
    target: '127.0.0.1', 'local-port': 9000, descr: 'portal', is_automatic: true },
];

function client(overrides: Record<string, any> = {}) {
  const post = jest.fn(async (path: string, body?: any) => {
    if (path in overrides) return overrides[path];
    if (path.endsWith('/source_nat/search_rule')) return { rows: outboundRows };
    if (path.endsWith('/d_nat/search_rule')) return { rows: forwardRows };
    if (path.endsWith('/add_rule')) return { result: 'saved', uuid: 'f00df00d-0000-4000-8000-000000000001' };
    if (path.includes('/del_rule/')) return { result: 'deleted' };
    if (path.endsWith('/apply')) return { status: 'OK' };
    if (path.endsWith('/source_nat/set')) return { result: 'saved' };
    return {};
  });
  const get = jest.fn(async () => ({ filter: { general: { snat_mode: {
    automatic: { selected: 0 }, hybrid: { selected: 0 }, advanced: { selected: 1 }, disabled: { selected: 0 } } } } }));
  return { post, get, search: post };
}

describe('NatApiResource', () => {
  it('normalizes outbound rules and marks generated ones as automatic', async () => {
    const rules = await new NatApiResource(client() as any).listOutbound();
    expect(rules[0]).toMatchObject({ uuid: MANUAL, automatic: false, interface: 'Uplink', enabled: true, nonat: false });
    expect(rules[1].automatic).toBe(true);
  });

  it('normalizes port forwards from the flattened d_nat rows', async () => {
    const [pf] = await new NatApiResource(client() as any).listPortForwards();
    expect(pf).toMatchObject({ automatic: true, enabled: true, destination_port: '80', local_port: '9000', description: 'portal' });
  });

  it('posts port forwards in the nested d_nat shape and applies', async () => {
    const c = client();
    const res = await new NatApiResource(c as any).addPortForward({ interface: 'wan', protocol: 'tcp', destination_port: '443', target: '192.0.2.10' });
    expect(res.uuid).toMatch(/^f00df00d/);
    const [, body] = c.post.mock.calls.find(([p]) => p.endsWith('/d_nat/add_rule'))!;
    expect(body.rule).toMatchObject({ destination: { network: 'wanip', port: '443' }, target: '192.0.2.10', 'local-port': '443', disabled: '0' });
    expect(c.post.mock.calls.some(([p]) => p === '/firewall/d_nat/apply')).toBe(true);
  });

  it('refuses to delete automatic rules and reports refusals', async () => {
    const api = new NatApiResource(client() as any);
    await expect(api.delete('d_nat', 'automatic_captiveportal_1')).rejects.toThrow(/not a rule uuid/);
    const bad = new NatApiResource(client({ '/firewall/source_nat/add_rule': { result: 'failed', validations: { 'rule.target': 'bad' } } }) as any);
    await expect(bad.addOutbound({ interface: 'wan', source_net: 'lan' })).rejects.toThrow(/rule\.target/);
  });

  it('leaves target out unless one is given (25.x and older require it, default wanip)', async () => {
    const c = client({ '/firewall/source_nat/add_rule': { result: 'saved', uuid: MANUAL } });
    const api = new NatApiResource(c as any);
    await api.addOutbound({ interface: 'wan', source_net: '192.0.2.0/24', nonat: true });
    await api.addOutbound({ interface: 'wan', source_net: 'lan', target: '198.51.100.7' });
    const sent = c.post.mock.calls.filter(([p]) => p.endsWith('/add_rule')).map(([, b]: any) => b.rule);
    expect('target' in sent[0]).toBe(false);
    expect(sent[1].target).toBe('198.51.100.7');
  });

  it('reports a dry run without applying', async () => {
    const c = client({ '/firewall/source_nat/add_rule': { result: 'dry-run', dryRun: true } });
    expect(await new NatApiResource(c as any).addOutbound({ interface: 'wan', source_net: 'lan' })).toEqual({ uuid: null, dryRun: true });
    expect(c.post.mock.calls.some(([p]) => p.endsWith('/apply'))).toBe(false);
  });
});

describe('NATResource on the API', () => {
  it("maps the API's 'advanced' mode to the tool's 'manual' and back", async () => {
    const c = client();
    const nat = new NATResource(c as any);
    expect(await nat.getOutboundMode()).toBe('manual');
    await nat.setOutboundMode('manual');
    expect(c.post.mock.calls.find(([p]) => p.endsWith('/source_nat/set'))![1]).toEqual({ filter: { general: { snat_mode: 'advanced' } } });
  });

  it('deletes by a unique description among manual rules only', async () => {
    const c = client();
    const nat = new NATResource(c as any);
    await nat.deleteOutboundRule('lan out');
    expect(c.post.mock.calls.some(([p]) => p === `/firewall/source_nat/del_rule/${MANUAL}`)).toBe(true);
    await expect(nat.deleteOutboundRule('Auto created rule')).rejects.toThrow(/No outbound NAT rules described/);
  });

  it('lists without SSH when the API is there', async () => {
    const rules = await new NATResource(client() as any).listOutboundRules();
    expect(rules.map(r => r.automatic)).toEqual([false, true]);
  });
});
