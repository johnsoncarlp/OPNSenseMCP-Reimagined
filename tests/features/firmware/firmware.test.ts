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

  // The search leaves notes out on every release; get/<uuid> has them from 26.1 on (#269).
  const uuid = 'aaaaaaaa-0000-4000-8000-000000000003';
  const withNotes = (note?: string) => new FirmwareResource(mock({
    '/core/snapshots/is_supported': { supported: true },
    '/core/snapshots/search': { rows: [{ uuid, name: 'before-update', active: '-' }] },
    [`/core/snapshots/get/${uuid}`]: { uuid, name: 'before-update', ...(note === undefined ? {} : { note }) },
    '/core/snapshots/add': { status: 'ok' },
  }) as any);

  it('shows the note of a snapshot', async () => {
    expect(await withNotes('26.7.10').listSnapshots()).toMatchObject([{ name: 'before-update', note: '26.7.10' }]);
    expect(await withNotes().listSnapshots()).toMatchObject([{ name: 'before-update', note: '' }]);
  });

  it('says when OPNsense did not keep the note', async () => {
    expect(await withNotes('26.7.10').createSnapshot('before-update', '26.7.10')).toEqual({ dryRun: false, name: 'before-update', uuid });
    expect((await withNotes().createSnapshot('before-update', '26.7.10')).warning).toMatch(/from 26\.1 on/);
    expect((await withNotes('26.7').createSnapshot('before-update', '26.7.10')).warning).toMatch(/shortened the note to: 26\.7$/);
    expect(await withNotes().createSnapshot('before-update')).toEqual({ dryRun: false, name: 'before-update', uuid });
  });
});

describe('firmware status', () => {
  it('summarizes firmware status', async () => {
    const get = jest.fn(async () => ({ product_version: '26.7.10', upgrade_packages: [{ name: 'opnsense' }], needs_reboot: '1' }));
    expect(await new StatusResource({ get } as any).firmware()).toMatchObject({
      version: '26.7.10', updatesAvailable: true, upgradePackages: ['opnsense'], needsReboot: true });
  });

  // Answers as FirmwareController::statusAction builds them (25.1 to 26.7), #188.
  const status = (answer: object) => new StatusResource({ get: async () => answer } as any).firmware();
  const checked = { last_check: 'Mon Dec 14 09:00:00 UTC 2026', product_version: '26.7.11', connection: 'ok', repository: 'ok' };

  it('says unknown, not up to date, when no check has run', async () => {
    const r = await status({ product: { product_version: '26.7.11', product_check: null }, status: 'none',
      status_msg: 'Firmware status requires to check for update first to provide more information.' });
    expect(r).toMatchObject({ version: '26.7.11', lastCheck: null, updatesAvailable: null, status: 'none' });
    expect(r.statusMessage).toMatch(/requires to check/);
    expect(r.hint).toMatch(/check_firmware_updates/);
  });

  it('says unknown, with the reason, when the check failed', async () => {
    const r = await status({ ...checked, connection: 'unresolved', status: 'error', status_msg: 'No address record found for the selected mirror.' });
    expect(r).toMatchObject({ updatesAvailable: null, status: 'error', statusMessage: 'No address record found for the selected mirror.' });
    expect(r).not.toHaveProperty('hint');
  });

  it('says no updates only after a check that found none', async () => {
    const r = await status({ ...checked, upgrade_packages: [], status: 'none', status_msg: 'There are no updates available on the selected mirror.' });
    expect(r).toMatchObject({ updatesAvailable: false, status: 'none' });
    expect(r).not.toHaveProperty('hint');
  });

  it('does not count the next major release as an update', async () => {
    const r = await status({ ...checked, upgrade_packages: [], upgrade_sets: [{ name: 'packages' }], upgrade_major_version: '27.1', status: 'upgrade' });
    expect(r).toMatchObject({ updatesAvailable: false, majorUpgrade: '27.1', status: 'upgrade' });
  });

  it.each([
    ['packages', { upgrade_packages: [{ name: 'opnsense' }], status: 'update' }],
    ['only a removed package', { remove_packages: [{ name: 'old' }], status: 'update' }],
    ['packages listed although the check ended in an error', { upgrade_packages: [{ name: 'opnsense' }], status: 'error' }],
  ])('says updates are pending: %s', async (_what, answer) => {
    expect(await status({ ...checked, ...answer })).toMatchObject({ updatesAvailable: true });
  });
});
