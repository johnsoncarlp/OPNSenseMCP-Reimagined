// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { HAProxyResource } from '../../../src/resources/services/haproxy/index.js';

const UUID = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';
// Fields of servers.server in os-haproxy's HAProxy.xml that the tools write.
const MODEL = ['enabled', 'name', 'address', 'port', 'mode', 'ssl', 'sslSNI', 'sslVerify', 'sslCA', 'maxConnections', 'weight', 'checkInterval'];

function setup(opts: { mode?: string; missing?: boolean; answers?: Record<string, unknown>; status?: string } = {}) {
  const mode = opts.mode ?? 'active';
  const get = jest.fn(async (path: string): Promise<any> => {
    if (path === '/haproxy/service/status') return { status: opts.status ?? 'stopped' };
    if (opts.missing) return [];
    return { server: { name: 'srv', ssl: '1', sslVerify: '1', mode: { active: { selected: 0 }, backup: { selected: 0 }, disabled: { selected: 0 }, [mode]: { selected: 1 } } } };
  });
  const post = jest.fn(async (path: string, _body?: any): Promise<any> => {
    for (const [key, answer] of Object.entries(opts.answers ?? {})) if (path.includes(key)) return answer;
    if (path.includes('/setServer/')) return { result: 'saved' };
    if (path.includes('/addServer')) return { uuid: UUID };
    if (path.endsWith('/reconfigure')) return { status: 'ok' };
    return { response: 'OK' };
  });
  const sent = (part: string) => post.mock.calls.find(c => c[0].includes(part))?.[1]?.server;
  return { ha: new HAProxyResource({ get, post } as any), post, sent };
}

describe('updateServer', () => {
  it('sends only the given field, under its model name (#246, #247)', async () => {
    const t = setup();
    await expect(t.ha.updateServer(UUID, { sslSNI: 'backend.example.net' })).resolves.toBe(true);
    expect(t.sent('setServer')).toEqual({ sslSNI: 'backend.example.net' });
  });

  it('does not touch TLS when only the port changes', async () => {
    const t = setup();
    await t.ha.updateServer(UUID, { port: 8443 });
    expect(t.sent('setServer')).toEqual({ port: '8443' });
  });

  it('sends explicit false, zero and empty values', async () => {
    const t = setup();
    await t.ha.updateServer(UUID, { sslVerify: false, weight: 0, sslSNI: '' });
    expect(t.sent('setServer')).toEqual({ sslVerify: '0', weight: '0', sslSNI: '' });
  });

  it.each([
    ['active', { backup: true }, { mode: 'backup' }],
    ['backup', { backup: false }, { mode: 'active' }],
    ['disabled', { backup: false, port: 1 }, { port: '1' }],
    ['disabled', { enabled: true }, { enabled: '1', mode: 'active' }],
    ['backup', { enabled: true }, { enabled: '1' }],
    ['active', { enabled: false }, { enabled: '0' }],
  ])('from mode %s, %j sends %j', async (mode, updates, expected) => {
    const t = setup({ mode });
    await t.ha.updateServer(UUID, updates);
    expect(t.sent('setServer')).toEqual(expected);
  });

  it('refuses an unknown uuid, which OPNsense would create', async () => {
    const t = setup({ missing: true });
    await expect(t.ha.updateServer(UUID, { port: 443 })).rejects.toThrow(/no server with uuid/);
    expect(t.post).not.toHaveBeenCalled();
  });

  it('writes nothing when there is nothing to change or a value is invalid', async () => {
    const t = setup();
    await expect(t.ha.updateServer(UUID, { checkEnabled: true })).rejects.toThrow(/no field to change/);
    await expect(t.ha.updateServer(UUID, { port: 70000 })).rejects.toThrow(/Invalid port/);
    await expect(t.ha.updateServer(UUID, { address: 'a b' })).rejects.toThrow(/Invalid server address/);
    expect(t.post).not.toHaveBeenCalled();
  });

  it('shows validation errors, and a change that was not applied', async () => {
    await expect(setup({ answers: { setServer: { result: 'failed', validations: { 'server.sslSNI': 'Should be a string' } } } })
      .ha.updateServer(UUID, { sslSNI: '!' })).rejects.toThrow(/Should be a string/);
    await expect(setup({ answers: { reconfigure: { status: 'failed' } } })
      .ha.updateServer(UUID, { port: 443 })).rejects.toThrow(/saved, but HAProxy did not apply/);
  });
});

it('addServerToBackend sends every setting under a model name (#246)', async () => {
  const t = setup();
  await t.ha.addServerToBackend(UUID, {
    name: 'srv', address: '192.0.2.10', port: 443, ssl: true, sslVerify: true, sslSNI: 'backend.example.net', sslCA: 'ca',
    weight: 5, backup: true, enabled: true, checkEnabled: true, checkInterval: 2000, maxConnections: 10,
  });
  const { backend: _backend, ...fields } = t.sent('addServer');
  expect(Object.keys(fields).sort()).toEqual([...MODEL].sort());
  expect(fields).toMatchObject({ sslSNI: 'backend.example.net', maxConnections: '10', mode: 'backup', sslVerify: '1' });
});

describe('controlService (#248)', () => {
  it('reload applies the saved configuration', async () => {
    const t = setup();
    await expect(t.ha.controlService('reload')).resolves.toBe(true);
    expect(t.post.mock.calls.map(c => c[0])).toEqual(['/haproxy/service/reconfigure']);
  });

  it.each(['start', 'stop', 'restart'] as const)('%s reads the answer of OPNsense', async action => {
    await expect(setup().ha.controlService(action)).resolves.toBe(true);
    await expect(setup({ answers: { [action]: { response: 'Error (1)' } } }).ha.controlService(action)).resolves.toBe(false);
  });

  it('start on a running HAProxy is a success', async () => {
    await expect(setup({ status: 'running', answers: { start: { response: 'Error (1)' } } }).ha.controlService('start')).resolves.toBe(true);
  });
});
