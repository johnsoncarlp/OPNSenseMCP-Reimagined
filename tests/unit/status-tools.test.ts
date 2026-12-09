// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { StatusResource } from '../../src/resources/diagnostics/status.js';
import { RuleOrderResource, tierOf } from '../../src/resources/firewall/rule-order.js';
import { KeaDhcpResource } from '../../src/resources/services/dhcp/kea.js';
import { WireGuardResource } from '../../src/resources/services/vpn/wireguard.js';

jest.useFakeTimers({ advanceTimers: 1000 });

describe('tierOf', () => {
  it.each([
    ['000001.1000001', 'automatic'], ['010000.0000003', 'automatic'], ['200000.0000002', 'floating'],
    ['300000.0000010', 'group'], ['400000.0000100', 'interface'], ['500000.1', 'other'], ['', 'other'],
  ])('%s -> %s', (so, tier) => expect(tierOf(so)).toBe(tier));
});

describe('RuleOrderResource', () => {
  const rows = [
    { uuid: 'iface-pass', sort_order: '400000.0000001', sequence: '1', enabled: '1', '%action': 'Pass', '%interface': 'IoT', description: 'iot pass' },
    { uuid: 'group-block', sort_order: '300000.0000050', sequence: '50', enabled: '1', '%action': 'Block', interface: 'trust_iot', description: 'group block' },
    { uuid: 'auto', sort_order: '000001.1', enabled: '1', action: 'block' },
    { uuid: 'other-iface', sort_order: '400000.0000002', sequence: '2', enabled: '1', '%interface': 'LAN', description: 'lan' },
  ];
  const client = {
    post: jest.fn(async () => ({ rows })),
    get: jest.fn(async () => ({ stats: { 'iface-pass': { packets: 0, states: 0 }, 'group-block': { packets: 12, states: 1 } } })),
  };

  it('orders by tier before sequence and drops automatic rules by default', async () => {
    const { rules } = await new RuleOrderResource(client as any).list();
    expect(rules.map(r => r.uuid)).toEqual(['group-block', 'iface-pass', 'other-iface']);
    expect(rules[0]).toMatchObject({ tier: 'group', packets: 12 });
  });

  it('filters to one interface (keeping group/floating) and to unused rules', async () => {
    const r = new RuleOrderResource(client as any);
    expect((await r.list({ interface: 'iot' })).rules.map(x => x.uuid)).toEqual(['group-block', 'iface-pass']);
    expect((await r.list({ unusedOnly: true })).rules.map(x => x.uuid)).toEqual(['iface-pass']);
  });
});

describe('RuleOrderResource on 25.1.5 - 26.1.0', () => {
  it('fetches the single-interface rules that search_rule without an interface leaves out', async () => {
    const floating = { uuid: 'float', sort_order: '200000.0000001', enabled: '1', description: 'floating' };
    const wanRule = { uuid: 'wan-rule', sort_order: '400000.0000001', enabled: '1', description: 'on wan' };
    const post = jest.fn(async (_p: string, body: any) => ({ rows: body.interface === 'wan' ? [wanRule, floating] : [floating] }));
    const get = jest.fn(async (p: string) => p === '/firewall/filter/get'
      ? { filter: { rules: { rule: {
          float: { interface: { wan: { selected: 1 }, lan: { selected: 1 } } },
          'wan-rule': { interface: { wan: { value: 'WAN', selected: 1 }, lan: { value: 'LAN', selected: 0 } } },
        } } } }
      : { stats: {} });
    const { rules } = await new RuleOrderResource({ post, get } as any).list();
    expect(rules.map(r => r.uuid)).toEqual(['float', 'wan-rule']);
    expect(post.mock.calls.filter(([, b]: any) => b.interface === 'wan')).toHaveLength(1);
  });
});

describe('StatusResource', () => {
  it('pings, reads the job, then stops and removes it', async () => {
    const post = jest.fn(async (path: string) => {
      if (path === '/diagnostics/ping/set') return { result: 'ok', uuid: 'job1' };
      if (path.startsWith('/diagnostics/ping/start/')) return { status: 'ok' };
      if (path === '/diagnostics/ping/search_jobs') return { rows: [{ id: 'job1', send: 3, received: 2, loss: '33.33 %', min: 1, avg: 2, max: 3 }] };
      return { status: 'ok' };
    });
    const res = await new StatusResource({ post } as any).ping('192.0.2.1', { seconds: 1 });
    expect(res).toMatchObject({ sent: 3, received: 2, loss: '33.33 %' });
    const paths = post.mock.calls.map(c => c[0]);
    expect(paths).toContain('/diagnostics/ping/stop/job1');
    expect(paths).toContain('/diagnostics/ping/remove/job1');
  });

  it('refuses to drop every state, and reports dry runs', async () => {
    const post = jest.fn(async () => ({ result: 'dry-run', dryRun: true }));
    const s = new StatusResource({ post } as any);
    await expect(s.killStates({})).rejects.toThrow(/refusing to drop every state/);
    expect(await s.killStates({ filter: '192.0.2.1' })).toEqual({ dropped: null, dryRun: true });
  });

  it('summarizes firmware status', async () => {
    const get = jest.fn(async () => ({ product_version: '26.7.10', upgrade_packages: [{ name: 'opnsense' }], needs_reboot: '1' }));
    expect(await new StatusResource({ get } as any).firmware()).toMatchObject({
      version: '26.7.10', updatesAvailable: true, upgradePackages: ['opnsense'], needsReboot: true });
  });
});

describe('Kea leases and WireGuard', () => {
  it('maps Kea lease rows and filters by interface identifier or description', async () => {
    const post = jest.fn(async () => ({ rows: [
      { address: '192.0.2.5', hwaddr: 'aa:bb:cc:00:00:01', hostname: 'cam', if: 'opt7', if_descr: 'Cameras', expire: 1800000000, state: 0, is_reserved: ['x'] },
      { address: '192.0.2.6', hwaddr: 'aa:bb:cc:00:00:02', hostname: 'tv', if: 'opt3', if_descr: 'IoT', expire: 0, state: 2, is_reserved: [] },
    ] }));
    const kea = new KeaDhcpResource({ post } as any);
    const all = await kea.listLeases();
    expect(all[0]).toMatchObject({ interface: 'Cameras', reserved: true, state: 'active' });
    expect(all[1]).toMatchObject({ reserved: false, state: 'expired-reclaimed', expires: null });
    expect((await kea.listLeases({ interface: 'opt7' })).map(l => l.hostname)).toEqual(['cam']);
    expect((await kea.listLeases({ interface: 'iot' })).map(l => l.hostname)).toEqual(['tv']);
  });

  it('never returns WireGuard private keys', async () => {
    const client = {
      get: jest.fn(async (p: string) => (p.endsWith('general/get') ? { general: { enabled: '1' } } : { rows: [] })),
      post: jest.fn(async () => ({ rows: [{ uuid: 'u', name: 'wg0', privkey: 'SECRET', psk: 'SECRET2', pubkey: 'pub' }] })),
    };
    const out = JSON.stringify(await new WireGuardResource(client as any).overview());
    expect(out).not.toContain('SECRET');
    expect(out).toContain('pub');
  });
});
