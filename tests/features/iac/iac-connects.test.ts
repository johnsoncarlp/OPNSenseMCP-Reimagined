// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The iac_* tools connect before they run, like every other tool, so they
// recover when the connection at start-up failed (#166).
import { describe, it, expect, jest } from '@jest/globals';
import { TOOLS_BY_NAME } from '../../../src/features/index.js';

const context = (ensureInitialized: () => Promise<void>): any => ({ ensureInitialized, resourcesOf: () => null });

describe('iac tools without a connection', () => {
  it.each([
    ['iac_plan_deployment', { name: 'lab', resources: [] }],
    ['iac_apply_deployment', { planId: 'p' }],
    ['iac_destroy_deployment', { deploymentId: 'lab' }],
  ])('%s tries to connect, and reports why it could not', async (name, args) => {
    const connect = jest.fn(async () => { throw new Error('firewall is rebooting'); });
    await expect(TOOLS_BY_NAME.get(name)!.handler(context(connect), args)).rejects.toThrow('firewall is rebooting');
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it('iac_list_resource_types needs no connection', async () => {
    const connect = jest.fn(async () => { throw new Error('firewall is rebooting'); });
    const r = await TOOLS_BY_NAME.get('iac_list_resource_types')!.handler(context(connect), {});
    expect(JSON.stringify(r.content)).toMatch(/opnsense:network:vlan/);
    expect(connect).not.toHaveBeenCalled();
  });
});
