// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// control_service (#194): OPNsense always answers "ok", so the state is read back.
import { describe, it, expect } from '@jest/globals';
import { controlService } from '../../../src/resources/diagnostics/system.js';

const row = (id: string, running: number, locked = 0) => ({ id, name: id.split('/')[0], running, locked, description: id });
/** A client whose service list goes through `states` one call at a time (the last one repeats). */
function fake(states: any[][], result: unknown = { result: 'ok' }) {
  const posts: string[] = []; let n = 0;
  const client: any = { get search() { return this.post; }, post: async (p: string) => {
    posts.push(p);
    if (p === '/core/service/search') return { rows: states[Math.min(n++, states.length - 1)] };
    return result;
  } };
  return { client, posts };
}
const noWait = async () => {};

describe('control_service', () => {
  it('restarts a service and waits until it runs again', async () => {
    const { client, posts } = fake([[row('unbound', 1)], [row('unbound', 0)], [row('unbound', 1)]]);
    expect(await controlService(client, 'unbound', 'restart', noWait)).toEqual({ service: 'unbound', action: 'restart', wasRunning: true, running: true });
    expect(posts).toContain('/core/service/restart/unbound');
  });

  it('sends the instance of a service with several', async () => {
    const { client, posts } = fake([[row('openvpn/1', 0)], [row('openvpn/1', 1)]]);
    await controlService(client, 'openvpn/1', 'start', noWait);
    expect(posts).toContain('/core/service/start/openvpn/1');
  });

  it('does not trust "ok" when the state does not change', async () => {
    const { client } = fake([[row('ntpd', 1)]]);
    await expect(controlService(client, 'ntpd', 'stop', noWait)).rejects.toThrow(/still running 15 seconds later/);
  });

  it('refuses the services that carry the API, without sending anything', async () => {
    for (const [id, action] of [['configd', 'restart'], ['webgui', 'stop'], ['webgui', 'start']] as const) {
      const { client, posts } = fake([[row(id, 1, 1)]]);
      await expect(controlService(client, id, action, noWait)).rejects.toThrow(/serves the API/);
      expect(posts.filter(p => p !== '/core/service/search')).toEqual([]);
    }
  });

  it('refuses to stop a locked service, restarts it without claiming its state', async () => {
    await expect(controlService(fake([[row('pf', 1, 1)]]).client, 'pf', 'stop', noWait)).rejects.toThrow(/locked/);
    expect(await controlService(fake([[row('pf', 1, 1)]]).client, 'pf', 'restart', noWait)).toMatchObject({ running: expect.stringMatching(/not checked/) });
  });

  it('refuses to stop syslog-ng and openssh, restarts them (#229)', async () => {
    for (const id of ['syslog-ng', 'openssh']) {
      const { client, posts } = fake([[row(id, 1)]]);
      await expect(controlService(client, id, 'stop', noWait)).rejects.toThrow(/not stopped from here.*Restart it instead/);
      expect(posts.filter(p => p !== '/core/service/search')).toEqual([]);
      const r = fake([[row(id, 1)], [row(id, 0)], [row(id, 1)]]);
      expect(await controlService(r.client, id, 'restart', noWait)).toMatchObject({ running: true });
      expect(r.posts).toContain(`/core/service/restart/${id}`);
    }
  });

  it('names list_services for an unknown id', async () => {
    await expect(controlService(fake([[row('unbound', 1)]]).client, 'unbund', 'restart', noWait)).rejects.toThrow(/no service "unbund".*list_services/);
  });

  it('reports a dry run without waiting', async () => {
    const { client } = fake([[row('unbound', 1)]], { result: 'ok', dryRun: true, uuid: '(dry run: nothing created)' });
    const r = await controlService(client, 'unbound', 'stop', noWait);
    expect(r).toEqual({ service: 'unbound', action: 'stop', dryRun: true, wasRunning: true });
  });
});
