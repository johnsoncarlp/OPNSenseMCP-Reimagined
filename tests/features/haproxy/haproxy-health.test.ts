// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The states of servers, as HAProxy's own statistics give them (#268).
import { describe, it, expect } from '@jest/globals';
import { HAProxyResource } from '../../../src/resources/services/haproxy/index.js';

const row = (pxname: string, svname: string, status: string) => ({ pxname, svname, status, weight: '7', act: '1', bck: '0', chkfail: '2', check_status: '' });
const resource = (rows: any[]) => new HAProxyResource({ get: async () => rows } as any);
const rows = [
  row('www', 'FRONTEND', 'OPEN'),
  ...[['a', 'UP'], ['b', 'DOWN'], ['c', 'MAINT'], ['d', 'no check'], ['e', 'DRAIN'], ['f', 'UP 1/3']].map(([name, status]) => row('web', name, status)),
  row('web', 'BACKEND', 'UP'),
  row('empty', 'BACKEND', 'UP'),
];

describe('the health of a backend', () => {
  it('is the state HAProxy reports for each server', async () => {
    const health = await resource(rows).getBackendHealth('web');
    expect(Object.fromEntries(Object.entries(health).map(([name, server]: [string, any]) => [name, server.status])))
      .toEqual({ a: 'up', b: 'down', c: 'maint', d: 'no check', e: 'drain', f: 'up 1/3' });
    expect(health.d).toEqual({ status: 'no check', lastCheck: '', weight: 7, checksFailed: 2 });
  });

  it('is empty only for a backend without servers', async () => {
    expect(await resource(rows).getBackendHealth('empty')).toEqual({});
  });

  it('is an error for a backend HAProxy does not run, also when it is off', async () => {
    await expect(resource(rows).getBackendHealth('wbe')).rejects.toThrow('HAProxy runs no backend "wbe". It runs: web, empty.');
    await expect(resource(rows).getBackendHealth('constructor')).rejects.toThrow('runs no backend');
    await expect(resource([]).getBackendHealth('web')).rejects.toThrow('It reports no backends');
  });
});
