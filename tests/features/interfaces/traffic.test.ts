// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import interfaces from '../../../src/features/interfaces.js';
import diagnostics from '../../../src/features/diagnostics.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const link = { name: 'igc0', mtu: 1500, network: '<Link#1>', 'received-packets': 10, 'received-errors': 2, 'dropped-packets': 1, 'received-bytes': 100, 'sent-packets': 20, 'send-errors': 3, 'sent-bytes': 200, collisions: 0 };
const statistics = {
  '[LAN] (igc0) / 192.0.2.1': { name: 'igc0', network: '192.0.2.0/24', 'received-packets': 5, 'received-bytes': 50, 'sent-packets': 6, 'sent-bytes': 60 },
  '[LAN] (igc0) / 02:00:00:00:00:01': link,
  '[pflog0] / pflog0': { ...link, name: 'pflog0' },
};

describe('get_interface_statistics', () => {
  const row = { device: 'igc0', name: 'LAN', mtu: 1500, in: { packets: 10, bytes: 100, errors: 2 }, out: { packets: 20, bytes: 200, errors: 3, drops: 1 }, collisions: 0 };
  it('returns one row per interface, from the link row', async () => {
    const fw = featureHarness(interfaces, { api: { 'GET /diagnostics/interface/get_interface_statistics': statistics } });
    const rows = JSON.parse(await fw.text('get_interface_statistics'));
    expect(rows).toEqual([row, { ...row, device: 'pflog0', name: 'pflog0' }]);
    expect(JSON.parse(await fw.text('get_interface_statistics', { interface: 'lan' }))).toEqual([row]);
    expect(await fw.text('get_interface_statistics', { interface: 'dmz' })).toMatch(/Unknown interface "dmz".*igc0 \(LAN\)/);
  });

  it('uses the spelling 25.1 grants', async () => {
    const fw = featureHarness(interfaces, { allowed: /getInterfaceStatistics/, api: { 'GET /diagnostics/interface/getInterfaceStatistics': statistics } });
    expect(JSON.parse(await fw.text('get_interface_statistics'))).toHaveLength(2);
  });
});

const reading = (time: number, bytes: number) => ({ time, interfaces: {
  lan: { name: 'LAN', device: 'igc0', 'bytes received': String(bytes), 'bytes transmitted': '0', 'packets received': String(bytes / 1000), 'packets transmitted': '0', 'input errors': '0', 'output errors': '0' },
  wan: { name: 'WAN', device: 'igc1' },
} });

it('get_interface_traffic compares two readings', async () => {
  let n = 0;
  const fw = featureHarness(interfaces, { api: { 'GET /diagnostics/traffic/interface': () => (n++ ? reading(102, 3_000_000) : reading(100, 1_000_000)) } });
  expect(JSON.parse(await fw.text('get_interface_traffic', { interface: 'LAN', seconds: 1 }))).toEqual({
    seconds: 2, interfaces: [{ interface: 'lan', name: 'LAN', device: 'igc0', inMbps: 8, outMbps: 0, inPacketsPerSecond: 1000, outPacketsPerSecond: 0, newErrors: 0 }],
  });
});

it('get_top_talkers asks for every interface, or the one named', async () => {
  const host = { address: '192.0.2.5', rname: 'pc.example.net', rate_in: '1 mb', rate_out: '2 kb', rate_bits_in: 1_000_000, rate_bits_out: 2000, details: [{ address: '198.51.100.7', rate_bits: 1 }, { address: '198.51.100.8', rate_bits: 9 }] };
  const fw = featureHarness(diagnostics, { api: {
    'GET /diagnostics/traffic/interface': reading(1, 0),
    'GET /diagnostics/traffic/top/lan,wan': { lan: { status: 'ok', records: [host] }, wan: { status: 'timeout', records: [] } },
    'GET /diagnostics/traffic/top/lan': { lan: { status: 'ok', records: [] } },
  } });
  expect(JSON.parse(await fw.text('get_top_talkers'))).toEqual({
    'lan (LAN)': [{ address: '192.0.2.5', name: 'pc.example.net', inMbps: 1, outMbps: 0.002, peers: ['198.51.100.8', '198.51.100.7'] }],
    'wan (WAN)': 'no answer: timeout',
  });
  expect(JSON.parse(await fw.text('get_top_talkers', { interface: 'igc0' }))).toEqual({ 'lan (LAN)': [] });
});

describe('port_probe', () => {
  const probe = (response: unknown, opts = {}) => featureHarness(diagnostics, { api: { 'POST /diagnostics/portprobe/set': response }, ...opts });
  it('runs a job on the firewall, so read-only mode refuses it and sends nothing (#238)', async () => {
    const ro = probe({ result: 'ok', response: { message: 'x' } }, { readOnly: true });
    expect(await ro.text('port_probe', { host: '192.0.2.1', port: 443 })).toMatch(/read-only mode/);
    expect(ro.requests).toEqual([]);
  });
  it('tells open from closed', async () => {
    const open = probe({ result: 'ok', response: { message: 'Connection to 192.0.2.1 443 port [tcp/https] succeeded!' } });
    expect(JSON.parse(await open.text('port_probe', { host: '192.0.2.1', port: 443 }))).toMatchObject({ open: true });
    expect(open.requests[0].body).toEqual({ portprobe: { settings: { hostname: '192.0.2.1', port: '443', ipproto: 'inet', showtext: '0' } } });
    const closed = probe({ result: 'ok', response: { message: 'nc: connect to 192.0.2.1 port 9 (tcp) failed: Connection refused' } });
    expect(JSON.parse(await closed.text('port_probe', { host: '192.0.2.1', port: 9 }))).toMatchObject({ open: false, message: expect.stringContaining('refused') });
  });
  it('does not call a port closed when nothing was tested', async () => {
    for (const response of [null, { message: '' }]) {
      expect(await probe({ result: 'ok', response }).text('port_probe', { host: '192.0.2.1', port: 9 })).toMatch(/was not tested/);
    }
  });
  it('passes on what OPNsense refuses', async () => {
    expect(await probe({ result: 'failed', validations: { 'portprobe.settings.port': 'Please specify a valid port number' } }).text('port_probe', { host: 'x', port: 99999 })).toMatch(/valid port number/);
  });
});
