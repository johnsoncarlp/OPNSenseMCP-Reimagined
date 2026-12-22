// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { WireGuardResource } from '../../../src/resources/services/vpn/wireguard.js';
import { OPNSenseAPIError } from '../../../src/api/client.js';

describe('WireGuard status', () => {
  it('never returns WireGuard private keys', async () => {
    const client = {
      get: jest.fn(async (p: string) => (p.endsWith('general/get') ? { general: { enabled: '1' } } : { rows: [] })),
      get search() { return this.post; },
      post: jest.fn(async () => ({ rows: [{ uuid: 'u', name: 'wg0', privkey: 'SECRET', psk: 'SECRET2', pubkey: 'pub' }] })),
    };
    const out = JSON.stringify(await new WireGuardResource(client as any).overview());
    expect(out).not.toContain('SECRET');
    expect(out).toContain('pub');
  });

  it('shows the tunnels only when the key has "VPN: WireGuard: Status" alone (GHSA-96g5-fph4-vmmr)', async () => {
    const refuse = async () => { throw new OPNSenseAPIError('Forbidden: the API user lacks the privilege "VPN: WireGuard: Configuration".', 403); };
    const client = {
      get: jest.fn(async (p: string) => (p.endsWith('service/show') ? { rows: [{ name: 'wg0', 'latest-handshake': 1 }] } : refuse())),
      get search() { return this.post; },
      post: jest.fn(refuse),
    };
    const out = await new WireGuardResource(client as any).overview();
    expect(out).toMatchObject({ enabled: 'unknown', instances: [], peers: [], status: [{ name: 'wg0' }] });
    expect(out.note).toMatch(/Status only.*WireGuard: Configuration/);
  });

  it('does not hide other errors', async () => {
    const client = { get: jest.fn(async () => { throw new OPNSenseAPIError('Server error', 500); }), post: jest.fn(async () => ({ rows: [] })), get search() { return this.post; } };
    await expect(new WireGuardResource(client as any).overview()).rejects.toThrow(/Server error/);
  });
});
