// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { mock } from '../../helpers/mock-client.js';
import { FirmwareResource } from '../../../src/resources/system/firmware.js';
import { StatusResource } from '../../../src/resources/diagnostics/status.js';

describe('FirmwareResource', () => {
  it('starts an update and returns the tail of the progress log', async () => {
    const c = mock({ '/core/firmware/update': { status: 'ok' }, '/core/firmware/upgradestatus': { status: 'running', log: 'a\nb\nc\nd\n' } });
    const f = new FirmwareResource(c as any);
    expect(await f.update()).toEqual({ started: true });
    expect(await f.progress(2)).toEqual({ status: 'running', log: 'c\nd' });
    expect(c.calls.some(x => x[1].includes('upgrade') && x[0] === 'POST')).toBe(false); // never the major upgrade
  });

  it('guards snapshots: ZFS only, safe names, never the active one', async () => {
    const snaps = { rows: [{ uuid: 'aaaaaaaa-0000-4000-8000-000000000001', name: 'default', active: 'NR' }, { uuid: 'aaaaaaaa-0000-4000-8000-000000000002', name: 'old', active: '-' }] };
    const ufs = new FirmwareResource(mock({ '/core/snapshots/is_supported': { supported: false } }) as any);
    await expect(ufs.createSnapshot()).rejects.toThrow(/ZFS/);
    const zfs = mock({ '/core/snapshots/is_supported': { supported: true }, '/core/snapshots/search': snaps, '/core/snapshots/del/': { status: 'ok' } });
    const f = new FirmwareResource(zfs as any);
    await expect(f.createSnapshot('bad name;rm')).rejects.toThrow(/letters, digits/);
    await expect(f.deleteSnapshot('default')).rejects.toThrow(/active boot environment/);
    expect(await f.deleteSnapshot('old')).toEqual({ dryRun: false, name: 'old' });
  });

  it('lists no snapshots when the firewall answers with null rows (26.7.11 without ZFS)', async () => {
    const f = new FirmwareResource(mock({ '/core/snapshots/search': { total: 2, rows: [null, null] } }) as any);
    expect(await f.listSnapshots()).toEqual([]);
  });
});

describe('firmware status', () => {
  it('summarizes firmware status', async () => {
    const get = jest.fn(async () => ({ product_version: '26.7.10', upgrade_packages: [{ name: 'opnsense' }], needs_reboot: '1' }));
    expect(await new StatusResource({ get } as any).firmware()).toMatchObject({
      version: '26.7.10', updatesAvailable: true, upgradePackages: ['opnsense'], needsReboot: true });
  });
});
