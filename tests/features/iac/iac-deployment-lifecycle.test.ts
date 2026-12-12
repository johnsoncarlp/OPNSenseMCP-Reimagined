// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// IaC plan/apply/destroy end to end: the real server over stdio, HOME in a
// temporary directory (deployment state), and a stand-in OPNsense API on
// 127.0.0.1 that keeps VLANs in memory.
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import fs from 'fs';
import http from 'http';
import os from 'os';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { DeploymentPlanner } from '../../../src/deployment/planner.js';
import { VlanResource } from '../../../src/resources/network/vlan-iac.js';

type Fake = { api: http.Server; url: string; vlans: Map<string, any>; calls: string[] };

async function fakeFirewall(): Promise<Fake> {
  const vlans = new Map<string, any>();
  const calls: string[] = [];
  let n = 0;
  const api = http.createServer((req, res) => {
    let data = '';
    req.on('data', c => { data += c; });
    req.on('end', () => {
      const url = req.url ?? '';
      if (req.method === 'POST') calls.push(url);
      let out: unknown = {};
      if (url === '/api/core/firmware/info') out = { product_version: '26.1' };
      else if (url.endsWith('/vlan_settings/addItem')) {
        const uuid = `0b6c1a52-1f0e-4c38-9a1d-${String(++n).padStart(12, '0')}`;
        vlans.set(uuid, JSON.parse(data).vlan);
        out = { result: 'saved', uuid };
      } else if (url.includes('/vlan_settings/setItem/')) out = { result: 'saved' };
      else if (url.includes('/vlan_settings/delItem/')) {
        const uuid = url.split('/').pop()!;
        out = { result: vlans.delete(uuid) ? 'deleted' : 'not found' };
      } else if (url.endsWith('/vlan_settings/reconfigure')) out = { status: 'ok' };
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(out));
    });
  });
  await new Promise<void>(r => api.listen(0, '127.0.0.1', r));
  return { api, url: `http://127.0.0.1:${(api.address() as AddressInfo).port}`, vlans, calls };
}

async function startServer(home: string, fw: Fake, extra: Record<string, string> = {}): Promise<Client> {
  const repo = process.cwd();
  const env = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
  const transport = new StdioClientTransport({
    command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
    cwd: repo, stderr: 'ignore',
    env: { ...env, HOME: home, USERPROFILE: home, OPNSENSE_HOST: fw.url, OPNSENSE_API_KEY: 'k', OPNSENSE_API_SECRET: 's', BACKUP_ENABLED: 'false', ...extra },
  });
  const client = new Client({ name: 'iac-lifecycle-test', version: '0' });
  await client.connect(transport);
  return client;
}

async function text(client: Client, name: string, args: Record<string, unknown>): Promise<string> {
  try {
    return ((await client.callTool({ name, arguments: args })) as { content: Array<{ text: string }> }).content[0].text;
  } catch (e) {
    return (e as Error).message;
  }
}

const vlan = (id: string, tag: number, description = id) =>
  ({ type: 'opnsense:network:vlan', id, name: id, properties: { interface: 'igb1', tag, description } });

async function planAndApply(client: Client, resources: any[]): Promise<{ plan: string; apply: string }> {
  const plan = await text(client, 'iac_plan_deployment', { name: 'lab', resources });
  const planId = /Plan ID: (\S+)/.exec(plan)![1];
  return { plan, apply: await text(client, 'iac_apply_deployment', { planId }) };
}

const stateFile = (home: string) => path.join(home, '.opnsense-mcp', 'state', 'lab.json');

describe('IaC deployment lifecycle', () => {
  let fw: Fake;
  let client: Client;
  let home: string;

  beforeAll(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'iac-lifecycle-'));
    fw = await fakeFirewall();
    client = await startServer(home, fw);
  }, 60000);

  afterAll(async () => {
    await client?.close();
    fw?.api.close();
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('records applied resources with their OPNsense uuid', async () => {
    const { apply } = await planAndApply(client, [vlan('guest', 100), vlan('iot', 200)]);
    expect(apply).toMatch(/Execution Successful/);
    const state = JSON.parse(fs.readFileSync(stateFile(home), 'utf8'));
    expect(Object.keys(state.resources).sort()).toEqual(['guest', 'iot']);
    expect(fw.vlans.has(state.resources.guest.outputs.uuid)).toBe(true);
  }, 30000);

  it('plans nothing for an unchanged deployment, and applying again creates no duplicates', async () => {
    const { plan } = await planAndApply(client, [vlan('guest', 100), vlan('iot', 200)]);
    expect(plan).toMatch(/Create: 0/);
    expect(fw.vlans.size).toBe(2);
  }, 30000);

  it('does not apply the same plan twice', async () => {
    const plan = await text(client, 'iac_plan_deployment', { name: 'lab', resources: [vlan('guest', 100), vlan('iot', 200), vlan('cams', 300)] });
    const planId = /Plan ID: (\S+)/.exec(plan)![1];
    expect(await text(client, 'iac_apply_deployment', { planId })).toMatch(/Execution Successful/);
    expect(await text(client, 'iac_apply_deployment', { planId })).toMatch(/Plan not found/);
    expect(fw.vlans.size).toBe(3);
  }, 30000);

  it('updates a changed resource in place and deletes one no longer listed', async () => {
    const before = JSON.parse(fs.readFileSync(stateFile(home), 'utf8')).resources;
    fw.calls.length = 0;
    const { plan, apply } = await planAndApply(client, [vlan('guest', 100, 'Guests'), vlan('iot', 200)]);
    expect(plan).toMatch(/Update: 1/);
    expect(plan).toMatch(/Delete: 1/);
    expect(apply).toMatch(/Execution Successful/);
    expect(fw.calls).toContain(`/api/interfaces/vlan_settings/setItem/${before.guest.outputs.uuid}`);
    expect(fw.vlans.has(before.cams.outputs.uuid)).toBe(false);
    const after = JSON.parse(fs.readFileSync(stateFile(home), 'utf8')).resources;
    expect(Object.keys(after).sort()).toEqual(['guest', 'iot']);
    expect(after.guest.properties.description).toBe('Guests');
  }, 30000);

  it('destroys by recorded uuid, treats "not found" as gone, and drops the state', async () => {
    const state = JSON.parse(fs.readFileSync(stateFile(home), 'utf8'));
    fw.vlans.delete(state.resources.iot.outputs.uuid);     // removed by hand meanwhile
    const out = await text(client, 'iac_destroy_deployment', { deploymentId: 'lab' });
    expect(out).toMatch(/destroyed/);
    expect(out).not.toMatch(/NOT fully/);
    expect(fw.vlans.size).toBe(0);
    expect(fs.existsSync(stateFile(home))).toBe(false);
  }, 30000);
});

describe('IaC apply in dry-run mode', () => {
  it('writes no state', async () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'iac-dry-run-'));
    const fw = await fakeFirewall();
    const client = await startServer(home, fw, { OPNSENSE_DRY_RUN: 'true' });
    try {
      const { apply } = await planAndApply(client, [vlan('guest', 100)]);
      expect(apply).toMatch(/DRY RUN/);
      expect(fw.vlans.size).toBe(0);
      expect(fs.existsSync(stateFile(home))).toBe(false);
    } finally {
      await client.close();
      fw.api.close();
      fs.rmSync(home, { recursive: true, force: true });
    }
  }, 60000);
});

describe('DeploymentPlanner', () => {
  const entry = (id: string, tag: number, type = 'opnsense:network:vlan') =>
    ({ id, type, name: id, properties: new VlanResource(id, id, { interface: 'igb1', tag, pcp: 0, enabled: true }).getProperties(), outputs: { uuid: `u-${id}` } });
  const desired = (id: string, tag: number) => new VlanResource(id, id, { interface: 'igb1', tag, pcp: 0, enabled: true });

  it('diffs requested resources against recorded state', async () => {
    const plan = await new DeploymentPlanner().planDeployment('lab',
      [desired('same', 1), desired('changed', 3), desired('new', 4), desired('retyped', 6)],
      [entry('same', 1), entry('changed', 2), entry('gone', 5), entry('retyped', 6, 'opnsense:firewall:rule')]);
    const byType = (t: string) => plan.executionWaves.flatMap(w => w.changes).filter(c => c.type === t).map(c => c.resource.id);
    expect(byType('create')).toEqual(['new']);
    expect(byType('update')).toEqual(['changed']);
    expect(byType('delete')).toEqual(['gone']);
    expect(byType('replace')).toEqual(['retyped']);
    expect(plan.summary).toEqual({ create: 1, update: 1, delete: 1, replace: 1 });
  });
});
