// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// OPNsense answers without the device when listing its devices takes over 20 s.
import { describe, it, expect } from '@jest/globals';
import interfaces from '../../../src/features/interfaces.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const config = async (overview: object, device: object = {}) => JSON.parse(await featureHarness(interfaces, { api: {
  'POST /interfaces/assignment/search_item': { rows: [{ identifier: 'wan', descr: 'Uplink', if: '' }] },
  'GET /interfaces/assignment/get_item/wan': { interface: { identifier: 'wan', descr: 'Uplink', if: device, enable: '1' } },
  'GET /interfaces/overview/interfacesInfo': overview,
} }).text('interface_get_config', { interfaceName: 'wan' }));

describe('interface_get_config when OPNsense leaves the device out', () => {
  it('takes it from the overview', async () => {
    const c = await config({ rows: [{ identifier: 'lan', device: 'igc1' }, { identifier: 'wan', device: 'igc0' }] });
    expect(c).toMatchObject({ identifier: 'wan', device: 'igc0', enable: '1' });
    expect(c.note).toBeUndefined();
  });

  it('says so when the overview does not know it either', async () => {
    expect(await config({ rows: [] })).toMatchObject({ device: '', note: expect.stringMatching(/did not say which device/) });
  });

  it('keeps the device OPNsense gave', async () => {
    expect((await config({ rows: [{ identifier: 'wan', device: 'other' }] }, { igc0: { value: 'igc0', selected: 1 } })).device).toBe('igc0');
  });
});
