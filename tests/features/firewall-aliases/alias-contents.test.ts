// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import { mock } from '../../helpers/mock-client.js';
import { FirewallAliasResource } from '../../../src/resources/firewall/alias.js';

describe('alias contents', () => {
  it('returns live alias entries and refuses odd alias names', async () => {
    const c = mock({ '/firewall/alias_util/list/': { total: 2, rows: [{ ip: '192.0.2.5' }, { ip: '192.0.2.6' }] },
      '/firewall/alias_util/find_references': { status: 'ok', matches: ['__opt3_network', 'cams'] } });
    const a = new FirewallAliasResource(c as any);
    expect(await a.liveContents('cams', 1)).toEqual({ alias: 'cams', total: 2, entries: ['192.0.2.5'], truncated: true });
    await expect(a.liveContents('../x')).rejects.toThrow(/Not an alias name/);
    expect(await a.aliasesContaining('192.0.2.5')).toEqual(['opt3 network', 'cams']);
  });
});
