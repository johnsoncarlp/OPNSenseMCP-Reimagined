// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Tools: VPN sessions. WireGuard's status is in diagnostics.ts.
import { VpnSessionResource } from '../resources/services/vpn/sessions.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'vpn',
  title: 'VPN sessions',
  resources: ({ client }) => ({ sessions: new VpnSessionResource(client) }),
  tools: [
    {
      name: 'list_openvpn_sessions',
      description: 'OpenVPN servers and clients with their status, and who is connected: user, addresses, since when, traffic. For WireGuard use get_wireguard_status.',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '23.1.5' },
      json: ({ res }) => res.sessions.openvpn(),
    },
    {
      name: 'list_ipsec_sessions',
      description: 'IPsec connections: whether each is up, its addresses, traffic and tunnels (phase 2)',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '22.7' },
      json: ({ res }) => res.sessions.ipsec(),
    },
  ],
});
