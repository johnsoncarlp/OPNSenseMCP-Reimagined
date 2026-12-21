// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { it, expect } from '@jest/globals';
import vpn from '../../../src/features/vpn.js';
import { featureHarness } from '../../helpers/feature-harness.js';

it('list_openvpn_sessions shows clients, servers and instances that are not running', async () => {
  const fw = featureHarness(vpn, { readOnly: true, api: { 'POST /openvpn/service/search_sessions': { rows: [
    { type: 'server', id: '1_203.0.113.5:1194', description: 'Road', status: 'ok', is_client: true, common_name: 'ann', real_address: '203.0.113.5:1194', virtual_address: '192.0.2.10', virtual_ipv6_address: '', connected_since: '2026-12-21 10:00:00', bytes_received: '10', bytes_sent: '20' },
    { type: 'client', id: '2', description: '', status: 'failed', bytes_received: null, bytes_sent: null },
    { type: 'server', id: '3', description: 'Spare', status: null, is_client: null },
  ] } } });
  expect(JSON.parse(await fw.text('list_openvpn_sessions'))).toEqual([
    { role: 'server', instance: 'Road', status: 'connected', user: 'ann', from: '203.0.113.5:1194', address: '192.0.2.10', since: '2026-12-21 10:00:00', bytesIn: 10, bytesOut: 20 },
    { role: 'client', instance: '2', status: 'failed' },
    { role: 'server', instance: 'Spare', status: 'not running' },
  ]);
});

it('list_ipsec_sessions reads the tunnels of connected ones only', async () => {
  const fw = featureHarness(vpn, { readOnly: true, api: {
    'POST /ipsec/sessions/search_phase1': { rows: [
      { name: 'con1', phase1desc: 'Office', connected: true, version: 'IKEv2', 'local-addrs': '192.0.2.1', 'remote-addrs': '203.0.113.9', 'bytes-in': 1, 'bytes-out': 2 },
      { name: 'con2', phase1desc: null, connected: false, version: 'IKEv2' },
    ] },
    'POST /ipsec/sessions/search_phase2': { rows: [{ name: 'c', phase2desc: 'LAN', state: 'INSTALLED', 'remote-host': '203.0.113.9', 'local-ts': '192.0.2.0/24', 'remote-ts': '198.51.100.0/24', 'bytes-in': '1', 'bytes-out': '2', 'install-time': '60' }] },
  } });
  const { connections: r } = JSON.parse(await fw.text('list_ipsec_sessions'));
  expect(r[0]).toMatchObject({ connection: 'Office', connected: true, tunnels: [{ name: 'LAN', state: 'INSTALLED', secondsUp: 60 }] });
  expect(r[1]).toMatchObject({ connection: 'con2', connected: false, tunnels: [] });
  expect(fw.requests.map(x => x.body.id).filter(Boolean)).toEqual(['con1']);
  const none = featureHarness(vpn, { api: { 'POST /ipsec/sessions/search_phase1': { rows: [] } } });
  expect(JSON.parse(await none.text('list_ipsec_sessions'))).toEqual({ connections: [], note: expect.stringMatching(/not running/) });
});
