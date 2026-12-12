// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import { mock } from '../../helpers/mock-client.js';
import { StatusResource } from '../../../src/resources/diagnostics/status.js';

describe('interface reload', () => {
  it('reloads an interface by name and reports failure', async () => {
    const rows = { rows: [{ identifier: 'opt1', description: 'BackupWAN', device: 'igc1' }] };
    const ok = mock({ '/interfaces/overview/interfaces_info': rows, '/interfaces/overview/reload_interface/': { message: 'OK' } });
    expect(await new StatusResource(ok as any).reloadInterface('backupwan')).toMatchObject({ interface: 'opt1 (BackupWAN)', dryRun: false });
    expect(ok.calls.at(-1)?.[1]).toBe('/interfaces/overview/reload_interface/opt1');
    const bad = mock({ '/interfaces/overview/interfaces_info': rows, '/interfaces/overview/reload_interface/': { message: 'failed' } });
    await expect(new StatusResource(bad as any).reloadInterface('opt1')).rejects.toThrow(/failed/);
    await expect(new StatusResource(bad as any).reloadInterface('nope')).rejects.toThrow(/Unknown interface "nope".*opt1 \(BackupWAN\)/);
  });
});
