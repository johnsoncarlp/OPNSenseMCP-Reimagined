// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { WireGuardResource } from '../../../src/resources/services/vpn/wireguard.js';

describe('WireGuard status', () => {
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
