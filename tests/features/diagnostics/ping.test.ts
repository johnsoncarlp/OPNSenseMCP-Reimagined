// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { StatusResource } from '../../../src/resources/diagnostics/status.js';

jest.useFakeTimers({ advanceTimers: 1000 });

describe('ping', () => {
  it('pings, reads the job, then stops and removes it', async () => {
    const post = jest.fn(async (path: string) => {
      if (path === '/diagnostics/ping/set') return { result: 'ok', uuid: 'job1' };
      if (path.startsWith('/diagnostics/ping/start/')) return { status: 'ok' };
      if (path === '/diagnostics/ping/search_jobs') return { rows: [{ id: 'job1', send: 3, received: 2, loss: '33.33 %', min: 1, avg: 2, max: 3 }] };
      return { status: 'ok' };
    });
    const res = await new StatusResource({ post, search: post } as any).ping('192.0.2.1', { seconds: 1 });
    expect(res).toMatchObject({ sent: 3, received: 2, loss: '33.33 %' });
    const paths = post.mock.calls.map(c => c[0]);
    expect(paths).toContain('/diagnostics/ping/stop/job1');
    expect(paths).toContain('/diagnostics/ping/remove/job1');
  });
});
