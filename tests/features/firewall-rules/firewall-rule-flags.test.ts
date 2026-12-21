// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Yes/no arguments of the firewall-rule tools: models send "false"/"0" as
// often as false, and truthiness turned "false" into negation on. Runs the
// real server over stdio against a stand-in API on 127.0.0.1 and checks the
// bodies it would send to OPNsense.
import { describe, it, expect, beforeAll, afterAll, beforeEach } from '@jest/globals';
import http from 'http';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { strictFlag } from '../../../src/utils/flag.js';

const UUID = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';
let api: http.Server;
let client: Client;
let bodies: Record<string, any> = {};

function answer(url: string): unknown {
  if (url === '/api/core/firmware/info') return { product_version: '26.1' };
  if (url.endsWith('/firewall/filter/addRule')) return { result: 'saved', uuid: UUID };
  if (url.includes('/firewall/filter/setRule/')) return { result: 'saved' };
  if (url.includes(`/firewall/filter/getRule/${UUID}`)) return { rule: {
    enabled: '1', log: '0', description: 'x',
    ipprotocol: { inet: { value: 'IPv4', selected: 0 }, inet6: { value: 'IPv6', selected: 1 }, inet46: { value: 'IPv4+IPv6', selected: 0 } },
  } };
  if (url.endsWith('/firewall/filter/apply')) return { status: 'ok' };
  return {};
}

beforeAll(async () => {
  api = http.createServer((req, res) => {
    let data = '';
    req.on('data', c => { data += c; });
    req.on('end', () => {
      const key = (req.url ?? '').replace(/\/[0-9a-f-]{36}$/, '');
      if (req.method === 'POST' && data) bodies[key] = JSON.parse(data);
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(answer(req.url ?? '')));
    });
  });
  await new Promise<void>(r => api.listen(0, '127.0.0.1', r));
  const repo = process.cwd();
  const env = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
  const transport = new StdioClientTransport({
    command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
    cwd: repo, stderr: 'ignore',
    env: { ...env, OPNSENSE_HOST: `http://127.0.0.1:${(api.address() as AddressInfo).port}`, OPNSENSE_API_KEY: 'k', OPNSENSE_API_SECRET: 's', BACKUP_ENABLED: 'false', IAC_ENABLED: 'false' },
  });
  client = new Client({ name: 'rule-flags-test', version: '0' });
  await client.connect(transport);
}, 60000);

afterAll(async () => {
  await client?.close();
  api?.close();
});

beforeEach(() => { bodies = {}; });

async function call(name: string, args: Record<string, unknown>): Promise<string> {
  try {
    const r = await client.callTool({ name, arguments: args }) as { content: Array<{ text: string }> };
    return r.content[0].text;
  } catch (e) {
    return (e as Error).message;
  }
}

const base = { action: 'pass', interface: 'lan', direction: 'in', protocol: 'any', source: 'lan_net', destination: '192.0.2.0/24' };

describe('firewall rule yes/no arguments', () => {
  it('create_firewall_rule reads "false" as no', async () => {
    await call('create_firewall_rule', { ...base, enabled: 'false', sourceNot: 'false', destinationNot: '0' });
    expect(bodies['/api/firewall/filter/addRule'].rule).toMatchObject({ enabled: '0', source_not: '0', destination_not: '0' });
  }, 30000);

  it('create_firewall_rule reads "true" as yes and keeps the defaults when omitted', async () => {
    await call('create_firewall_rule', { ...base, destinationNot: 'true' });
    expect(bodies['/api/firewall/filter/addRule'].rule).toMatchObject({ enabled: '1', source_not: '0', destination_not: '1' });
  }, 30000);

  it('rejects a value that is neither yes nor no, and sends nothing', async () => {
    const text = await call('create_firewall_rule', { ...base, destinationNot: 'maybe' });
    expect(text).toMatch(/destinationNot must be true or false/);
    expect(bodies['/api/firewall/filter/addRule']).toBeUndefined();
  }, 30000);

  it('update_firewall_rule reads "false" as no', async () => {
    await call('update_firewall_rule', { uuid: UUID, enabled: 'false', destinationNot: 'false', log: '0' });
    expect(bodies['/api/firewall/filter/setRule'].rule).toEqual({ enabled: '0', destination_not: '0', log: '0' });
  }, 30000);

  it('toggle_firewall_rule_log reads "false" as off', async () => {
    await call('toggle_firewall_rule_log', { uuid: UUID, enable: 'false' });
    expect(bodies['/api/firewall/filter/setRule'].rule).toEqual({ log: '0' });
  }, 30000);
});

// ipprotocol was fixed to IPv4 and nothing said so (#152).
describe('firewall rule address family', () => {
  it('create_firewall_rule sends ipprotocol and names the family', async () => {
    for (const [ipprotocol, label] of [['inet', /IPv4 only \(inet\)/], ['inet6', /IPv6 only \(inet6\)/], ['inet46', /IPv4 and IPv6 \(inet46\)/]] as const) {
      const text = await call('create_firewall_rule', { ...base, ipprotocol });
      expect(bodies['/api/firewall/filter/addRule'].rule.ipprotocol).toBe(ipprotocol);
      expect(text).toMatch(label);
    }
  }, 30000);

  it('create_firewall_rule still defaults to IPv4, and says it was the default', async () => {
    const text = await call('create_firewall_rule', base);
    expect(bodies['/api/firewall/filter/addRule'].rule.ipprotocol).toBe('inet');
    expect(text).toMatch(/IPv4 only \(inet\).*default.*inet46/s);
  }, 30000);

  it('create_firewall_preset names the family', async () => {
    const text = await call('create_firewall_preset', { preset: 'block-all', interface: 'lan' });
    expect(text).toMatch(/IPv4 only \(inet\)/);
  }, 30000);

  it('update_firewall_rule changes ipprotocol', async () => {
    const text = await call('update_firewall_rule', { uuid: UUID, ipprotocol: 'inet46' });
    expect(bodies['/api/firewall/filter/setRule'].rule).toEqual({ ipprotocol: 'inet46' });
    expect(text).toMatch(/IPv4 and IPv6 \(inet46\)/);
  }, 30000);

  it('update_firewall_rule names the family the rule already had', async () => {
    const text = await call('update_firewall_rule', { uuid: UUID, description: 'y' });
    expect(bodies['/api/firewall/filter/setRule'].rule).toEqual({ description: 'y' });
    expect(text).toMatch(/IPv6 only \(inet6\)/);
  }, 30000);

  it('rejects any other value, and sends nothing', async () => {
    for (const [tool, args] of [['create_firewall_rule', base], ['update_firewall_rule', { uuid: UUID }]] as const) {
      expect(await call(tool, { ...args, ipprotocol: 'ipv6' })).toMatch(/ipprotocol must be one of "inet", "inet6", "inet46"/);
    }
    expect(bodies).toEqual({});
  }, 30000);
});

describe('strictFlag', () => {
  it('accepts the usual spellings and rejects the rest', () => {
    for (const v of [true, 1, '1', 'true', 'yes', 'on', 'TRUE']) expect(strictFlag(v, 'x')).toBe('1');
    for (const v of [false, 0, '0', 'false', 'no', 'off']) expect(strictFlag(v, 'x')).toBe('0');
    for (const v of ['maybe', '', null, 2]) expect(() => strictFlag(v, 'x')).toThrow(/x must be true or false/);
  });
});
