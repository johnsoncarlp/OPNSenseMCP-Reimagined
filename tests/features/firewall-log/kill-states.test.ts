// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { StatusResource } from '../../../src/resources/diagnostics/status.js';

describe('clearing firewall states', () => {
  it('refuses to drop every state, and reports dry runs', async () => {
    const post = jest.fn(async () => ({ result: 'dry-run', dryRun: true }));
    const s = new StatusResource({ post } as any);
    await expect(s.killStates({})).rejects.toThrow(/refusing to drop every state/);
    expect(await s.killStates({ filter: '192.0.2.1' })).toEqual({ dropped: null, dryRun: true });
  });
});
