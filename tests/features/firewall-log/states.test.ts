// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import firewallLog from '../../../src/features/firewall-log.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const state = (src: string, dst: string, more = {}) => ({
  proto: 'tcp', direction: 'in', iface: 'igc0', interface: 'LAN', src_addr: src, src_port: '34162', dst_addr: dst, dst_port: '443', state: 'ESTABLISHED:ESTABLISHED',
  age: '00:09:59', pkts: [37, 36], bytes: [3700, 7400], nat_addr: null, nat_port: null, gateway: null, label: 'abc', descr: 'Allow HTTPS', ...more,
});
const table = [
  state('192.0.2.4', '198.51.100.7'),
  state('192.0.2.40', '198.51.100.7', { 'route-to': '203.0.113.1' }),
  state('192.0.2.9', '198.51.100.8', { nat_addr: '192.0.2.4', nat_port: '5000', direction: 'out', proto: 'udp' }),
  state('2001:db8::4', '2001:db8:1::7', { dst_port: '53' }),
];
const fake = (rows: unknown[]) => featureHarness(firewallLog, { readOnly: true, api: { 'POST /diagnostics/firewall/query_states': (b: any) => {
  // As before 26.1.3: the phrase loses its colons, and without an address in it nothing matches.
  const words = String(b.searchPhrase).replace(/:/g, '').split(' ').filter(Boolean);
  const found = words.length ? rows.filter((r: any) => words.some(w => [r.src_addr, r.dst_addr, r.nat_addr].includes(w))) : rows;
  const from = (b.current - 1) * b.rowCount;
  return { rows: found.slice(from, from + b.rowCount), total: found.length };
} } });
const run = async (args: Record<string, unknown>, rows: unknown[] = table) => JSON.parse(await fake(rows).text('list_firewall_states', args));

describe('list_firewall_states', () => {
  it('returns one line per state', async () => {
    const r = await run({});
    expect(r).toMatchObject({ scanned: 4, matched: 4, returned: 4, truncated: false });
    expect(r.states[0]).toBe('tcp in LAN 192.0.2.4:34162 -> 198.51.100.7:443 ESTABLISHED:ESTABLISHED age 00:09:59 pkts 37/36 bytes 3700/7400 rule "Allow HTTPS"');
    expect(r.states[1]).toContain('route-to 203.0.113.1');
    expect(r.states[2]).toContain('nat 192.0.2.4:5000');
    expect(r.states[3]).toContain('[2001:db8::4]:34162 -> [2001:db8:1::7]:53');
  });

  it.each([
    [{ host: '192.0.2.4' }, 1], [{ src: '192.0.2.4' }, 1], [{ dst: '192.0.2.4' }, 0], [{ host: '192.0.2.0/24' }, 3], [{ src: '192.0.2.40/32' }, 1],
    [{ dst: '198.51.100.7' }, 2], [{ port: 53 }, 1], [{ port: 44 }, 0], [{ proto: 'UDP' }, 1], [{ direction: 'out' }, 1],
    [{ host: '2001:db8:0:0::4' }, 1], [{ host: '2001:db8::/32' }, 1], [{ src: '192.0.2.0/24', proto: 'tcp', port: 443 }, 2],
  ])('%j matches exactly %s', async (args, n) => {
    expect((await run(args)).matched).toBe(n);
  });

  it('lets the firewall narrow the search by address, not by network', async () => {
    const fw = fake(table);
    await fw.text('list_firewall_states', { host: '192.0.2.4', search: 'https' });
    await fw.text('list_firewall_states', { host: '192.0.2.0/24' });
    await fw.text('list_firewall_states', { host: '2001:db8::4' });
    expect(fw.requests.map(r => r.body.searchPhrase)).toEqual(['192.0.2.4', '', '']);
  });

  it.each([['allow https', 4], ['HTTPS 198.51.100.7', 2], ['192.0.2.4', 2], ['192.0.2.40', 1], ['2001:db8::/32', 1], ['udp', 1], ['nothing', 0]])(
    'search %j finds %s', async (search, n) => {
      expect((await run({ search })).matched).toBe(n);
    });

  it.each(['192.0.2', 'pc', '192.0.2.0/33', '192.0.2.0/24/1', '192.0.2.0/'])('refuses %j as an address', async host => {
    const fw = fake(table);
    expect(await fw.text('list_firewall_states', { host })).toMatch(/must be an IP address or a CIDR/);
    expect(fw.requests).toEqual([]);
  });

  it('stops at the limit, and says there are more', async () => {
    const r = await run({}, Array.from({ length: 25_000 }, () => table[0]));
    expect(r).toMatchObject({ scanned: 10_000, returned: 50, truncated: true });
  });

  it('counts a table past the first rows from one answer, never from pages (#221)', async () => {
    const many = [...Array.from({ length: 12_000 }, () => table[0]), ...Array.from({ length: 3 }, () => table[1])];
    const fw = fake(many);
    expect(JSON.parse(await fw.text('list_firewall_states', { count_by: 'route_to' })))
      .toEqual({ scanned: 12_003, matched: 12_003, truncated: false, counts: { none: 12_000, '203.0.113.1': 3 } });
    expect(fw.requests.map(r => [r.body.current, r.body.rowCount])).toEqual([[1, 10_000], [1, 50_000]]);
  });

  it('marks a count as partial when the table is larger than it scans', async () => {
    expect(await run({ count_by: 'source' }, Array.from({ length: 60_000 }, () => table[0]))).toMatchObject({ scanned: 50_000, truncated: true });
  });

  it('returns the full rows with verbose', async () => {
    expect((await run({ verbose: true, limit: 1 })).states).toEqual([table[0]]);
  });
});
