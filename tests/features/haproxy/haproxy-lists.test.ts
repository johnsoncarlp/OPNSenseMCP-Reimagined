// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The lists show what is stored, also on OPNsense 25.1, whose search endpoints leave most fields out (#270).
import { describe, it, expect } from '@jest/globals';
import { HAProxyResource } from '../../../src/resources/services/haproxy/index.js';

const chosen = (...keys: string[]) => Object.fromEntries([['', { value: 'none', selected: 0 }], ['other', { value: 'other', selected: 0 }], ...keys.map(k => [k, { value: k, selected: 1 }])]);
const settings = { haproxy: {
  servers: { server: { s1: { name: 'one', address: '192.0.2.10', port: '8443', ssl: '1', sslVerify: '1', weight: '7', mode: chosen('backup') } } },
  backends: { backend: { b1: { name: 'web', enabled: '1', mode: chosen('tcp'), algorithm: chosen('leastconn'), description: 'mine', linkedServers: chosen('s1') } } },
  acls: { acl: { a1: { name: 'admin', expression: chosen('path_beg'), path_beg: '/admin', negate: '0' } } },
  actions: { action: { c1: { name: 'deny', testType: chosen('unless'), type: chosen('http-request_deny'), linkedAcls: chosen('a1') } } },
  frontends: { frontend: { f1: { name: 'in', enabled: '0', mode: chosen('http'), bind: chosen('192.0.2.1:443'), defaultBackend: chosen('b1'), description: 'edge', linkedActions: chosen('c1') } } },
} };
const uuid = 'aaaaaaaa-0000-4000-8000-000000000001';
const asked: string[] = [];
const resource = (all: any = settings) => new HAProxyResource({ get: async (path: string) => {
  asked.push(path);
  if (path === '/haproxy/settings/get') return all;
  if (path === `/haproxy/settings/getBackend/${uuid}`) return { backend: settings.haproxy.backends.backend.b1 };
  if (path === `/haproxy/settings/getFrontend/${uuid}`) return { frontend: settings.haproxy.frontends.frontend.f1 };
  throw new Error(`unexpected ${path}`);
} } as any);
const backend = { name: 'web', enabled: true, mode: 'tcp', balance: 'leastconn', description: 'mine',
  servers: [{ uuid: 's1', name: 'one', address: '192.0.2.10', port: 8443, ssl: true, sslVerify: true, weight: 7, backup: true }] };
const frontend = { name: 'in', enabled: false, bind: '192.0.2.1:443', mode: 'http', backend: 'b1', description: 'edge',
  acls: [{ uuid: 'a1', name: 'admin', expression: 'path_beg', value: '/admin' }], actions: [{ uuid: 'c1', type: 'http-request_deny', operator: 'unless', aclNames: ['admin'] }] };

describe('HAProxy lists', () => {
  it('show the stored values of backends and frontends', async () => {
    expect(await resource().listBackends()).toMatchObject([{ uuid: 'b1', ...backend }]);
    expect(await resource().listFrontends()).toMatchObject([{ uuid: 'f1', ...frontend }]);
  });

  it('and so do single ones, with their servers, ACLs and actions', async () => {
    expect(await resource().getBackend(uuid)).toMatchObject({ uuid, ...backend });
    expect(await resource().getFrontend(uuid)).toMatchObject({ uuid, ...frontend });
    expect(asked.filter(path => /search/i.test(path))).toEqual([]);
  });

  it('are empty without items, and an error without an answer', async () => {
    expect(await resource({ haproxy: { backends: { backend: [] } } }).listBackends()).toEqual([]);
    await expect(resource({}).listBackends()).rejects.toThrow('no HAProxy settings');
  });
});
