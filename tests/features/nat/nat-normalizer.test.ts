// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

/**
 * NAT on releases that keep it in config.xml (port forwards and GUI outbound
 * rules before 26.1, the outbound mode before 26.1.11): parsing, the SSH helper
 * and how NATResource picks between the API and config.xml.
 *
 * config.xml is read through xml2js (explicitArray: false, ignoreAttrs: true),
 * so flags arrive as strings: "1", "0" or "" (an empty element, which OPNsense
 * treats as set). Testing presence or truthiness got these wrong (issue #98).
 */
import { describe, it, expect, beforeEach } from '@jest/globals';
import { NATResource } from '../../../src/resources/firewall/nat.js';
import { OPNSenseAPIError } from '../../../src/api/client.js';
import { LegacyNat, legacyNatFromConfig, legacyNatScript, legacyAddress } from '../../../src/resources/firewall/nat-legacy.js';

// The rule from the issue report: enabled, logging off, sync on.
const PF = {
  sequence: '200', disabled: '0', nordr: '0', interface: 'wan', protocol: 'tcp',
  destination: { network: 'wanip', port: '32400' }, target: '10.0.0.50', 'local-port': '32400',
  log: '0', descr: 'Plex Server Remote Access Redirect NAT', nosync: '0', pass: 'pass',
};
const OUT = {
  interface: 'wan', disabled: '0', source: { network: 'lan' }, target: '', nonat: '0', log: '0', descr: 'out',
};
const cfg = (pf: any[], out: any[], mode?: string) => ({ nat: { rule: pf, outbound: { ...(mode ? { mode } : {}), rule: out } } });

describe('legacyNatFromConfig flags (issue #98)', () => {
  it('reads the issue payload correctly: enabled, log off', () => {
    const [r] = legacyNatFromConfig(cfg([PF], [])).portForwards;
    expect(r).toMatchObject({ id: '#0', enabled: true, log: false, target: '10.0.0.50', local_port: '32400',
      destination_net: 'wanip', destination_port: '32400', description: PF.descr });
  });
  it('disabled "1" and an empty <disabled/> both mean disabled; absent means enabled', () => {
    const { disabled, ...none } = PF;
    const rules = legacyNatFromConfig(cfg([{ ...PF, disabled: '1' }, { ...PF, disabled: '' }, none], [])).portForwards;
    expect(rules.map(r => r.enabled)).toEqual([false, false, true]);
  });
  it('reads outbound nonat and log by value', () => {
    const [off, on] = legacyNatFromConfig(cfg([], [OUT, { ...OUT, nonat: '1', log: '1' }])).outbound;
    expect([off.nonat, off.log, off.enabled]).toEqual([false, false, true]);
    expect([on.nonat, on.log]).toEqual([true, true]);
  });
  it('accepts a single rule (xml2js gives an object, not an array) and no rules at all', () => {
    expect(legacyNatFromConfig({ nat: { rule: PF } }).portForwards).toHaveLength(1);
    expect(legacyNatFromConfig({}).portForwards).toEqual([]);
    expect(legacyNatFromConfig({ nat: { outbound: { mode: 'hybrid' } } })).toMatchObject({ mode: 'hybrid', outbound: [] });
  });
  it('formats addresses, including negation', () => {
    expect(legacyAddress({ any: '' })).toBe('any');
    expect(legacyAddress({ not: '1', address: '10.0.0.0/8' })).toBe('!10.0.0.0/8');
    expect(legacyAddress({ network: 'lan' })).toBe('lan');
    expect(legacyAddress(undefined)).toBe('any');
  });
});

describe('legacy NAT helper', () => {
  it('embeds the request as base64 JSON in the PHP script', () => {
    const php = legacyNatScript({ op: 'del_pf', id: '#3' });
    expect(php).not.toContain('MCP_REQUEST');
    const b64 = php.match(/base64_decode\('([^']+)'\)/)![1];
    expect(JSON.parse(Buffer.from(b64, 'base64').toString())).toEqual({ op: 'del_pf', id: '#3' });
    expect(php).toContain('write_config(');
    expect(php).toContain('filter_configure()');
  });

  const ssh = (stdout: string, success = true) => ({
    calls: [] as any[],
    async runScript(interp: string, script: string, opts: any) { this.calls.push({ interp, script, opts }); return { success, stdout, stderr: '', exitCode: success ? 0 : 1 }; },
  });

  it('needs SSH to write, and says which release has it in the API', async () => {
    const l = new LegacyNat({} as any, null);
    await expect(l.write({ op: 'set_mode', mode: 'hybrid' }, 'Setting the NAT mode')).rejects.toThrow(/needs SSH.*26\.1\.11/);
    await expect(l.write({ op: 'del_pf', id: 'x' }, 'Deleting')).rejects.toThrow(/needs SSH.*from 26\.1\)/);
  });
  it('runs php as a mutating script and returns its answer', async () => {
    const s = ssh('{"ok":true,"id":"#2"}');
    const l = new LegacyNat({} as any, s as any);
    await expect(l.write({ op: 'del_out', id: 'x' }, 'Deleting')).resolves.toEqual({ ok: true, id: '#2' });
    expect(s.calls[0]).toMatchObject({ interp: '/usr/local/bin/php', opts: { mutating: true } });
  });
  it('passes the firewall refusal on', async () => {
    const l = new LegacyNat({} as any, ssh('{"ok":false,"error":"no rule described \'x\'"}') as any);
    await expect(l.write({ op: 'del_pf', id: 'x' }, 'Deleting a port forward')).rejects.toThrow(/refused: no rule described 'x'/);
  });
  it('reports dry runs without parsing', async () => {
    const l = new LegacyNat({} as any, ssh('DRY RUN: script was not executed') as any);
    await expect(l.write({ op: 'del_pf', id: 'x' }, 'Deleting')).resolves.toEqual({ ok: true, dryRun: true });
  });
  it('reads config.xml from the backup API without SSH', async () => {
    const xml = '<?xml version="1.0"?><opnsense><nat><outbound><mode>advanced</mode></outbound>' +
      '<rule><interface>wan</interface><descr>a</descr><target>10.0.0.1</target></rule></nat></opnsense>';
    const l = new LegacyNat({ getBinary: async (p: string) => { expect(p).toBe('/core/backup/download/this'); return Buffer.from(xml); } } as any, null);
    const c = await l.read();
    expect(c.mode).toBe('advanced');
    expect(c.portForwards[0]).toMatchObject({ id: '#0', description: 'a', target: '10.0.0.1' });
  });
});

// A release before 26.1: source_nat in the API, no d_nat, mode not in the API.
function pre261(xml: string, extra: Record<string, any> = {}) {
  const posts: any[] = [];
  const client = {
    async search(path: string, body?: any) { return (this as any).post(path, body); },
    async post(path: string, body: any) {
      posts.push({ path, body });
      if (path.startsWith('/firewall/d_nat/')) throw new OPNSenseAPIError('Endpoint not found', 404);
      if (path === '/firewall/source_nat/search_rule') return { rows: [{ uuid: '11111111-2222-4333-8444-555555555555', interface: 'wan', description: 'api rule', enabled: '1' }] };
      if (path.includes('/del_rule/')) return { result: 'deleted' };
      if (path.endsWith('/apply')) return { status: 'OK\n\n' };
      return extra[path] ?? {};
    },
    async get(path: string) {
      if (path.startsWith('/firewall/source_nat/get')) return { snatrules: {} };   // no mode setting before 26.1.11
      throw new OPNSenseAPIError('Endpoint not found', 404);
    },
    async getBinary() { return Buffer.from(xml); },
  };
  return { client, posts };
}
const XML = '<opnsense><nat><outbound><rule><interface>wan</interface><source><network>lan</network></source>' +
  '<descr>gui rule</descr></rule></outbound><rule><interface>wan</interface><protocol>tcp</protocol>' +
  '<destination><network>wanip</network><port>8443</port></destination><target>10.0.0.5</target>' +
  '<local-port>443</local-port><descr>pf</descr></rule></nat></opnsense>';

describe('NATResource before 26.1', () => {
  beforeEach(() => { delete process.env.OPNSENSE_SSH_HOST; delete process.env.OPNSENSE_SSH_USERNAME; });

  it('lists API and GUI outbound rules together', async () => {
    const nat = new NATResource(pre261(XML).client as any);
    const rules = await nat.listOutboundRules();
    expect(rules.map(r => [r.description, r.uuid, r.legacy ?? false])).toEqual([
      ['api rule', '11111111-2222-4333-8444-555555555555', false], ['gui rule', '#0', true]]);
  });
  it('lists port forwards from config.xml', async () => {
    const nat = new NATResource(pre261(XML).client as any);
    expect(await nat.listPortForwards()).toMatchObject([{ uuid: '#0', target: '10.0.0.5', local_port: '443', legacy: true }]);
  });
  it('reads a missing mode element as automatic', async () => {
    expect(await new NATResource(pre261(XML).client as any).getOutboundMode()).toBe('automatic');
  });
  it('sends port forward and mode changes through the SSH helper, mapping manual to advanced', async () => {
    const nat: any = new NATResource(pre261(XML).client as any);
    const calls: any[] = [];
    nat.legacy.write = async (req: any) => { calls.push(req); return { ok: true, id: '#1' }; };
    await expect(nat.createPortForward({ interface: 'wan', protocol: 'tcp', destination_port: '80', target: '10.0.0.9', description: 'web' }))
      .resolves.toEqual({ uuid: '#1', success: true, pass: true });
    await nat.setOutboundMode('manual');
    await nat.deletePortForward('web');
    expect(calls).toEqual([
      expect.objectContaining({ op: 'add_pf', destination_port: '80', local_port: '80', descr: 'web', pass: true }),
      { op: 'set_mode', mode: 'advanced' },
      { op: 'del_pf', id: 'web' },
    ]);
  });
  it('deletes an API outbound rule through the API and a GUI one through SSH', async () => {
    const { client, posts } = pre261(XML);
    const nat: any = new NATResource(client as any);
    const calls: any[] = [];
    nat.legacy.write = async (req: any) => { calls.push(req); return { ok: true }; };
    await nat.deleteOutboundRule('api rule');
    await nat.deleteOutboundRule('gui rule');
    expect(posts.some(p => p.path === '/firewall/source_nat/del_rule/11111111-2222-4333-8444-555555555555')).toBe(true);
    expect(calls).toEqual([{ op: 'del_out', id: 'gui rule' }]);
  });
  it('fails loudly, not with an empty list, when it cannot read config.xml', async () => {
    const notFound = async () => { throw new OPNSenseAPIError('Endpoint not found', 404); };
    const nat = new NATResource({ get: notFound, post: notFound, search: notFound, getBinary: notFound } as any);
    await expect(nat.listPortForwards()).rejects.toThrow(/Cannot read the NAT configuration/);
    await expect(nat.listOutboundRules()).rejects.toThrow(/Cannot read the NAT configuration/);
  });
});

// 26.1.11+: source_nat/search_rule lists manual rules only in hybrid and advanced mode
// (OPNsense's SourceNatController::searchRuleAction), so they come from config.xml.
const MODEL_UUID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const MODEL_XML = '<opnsense><OPNsense><Firewall><Filter><snatrules>' +
  `<rule uuid="${MODEL_UUID}"><enabled>0</enabled><nonat>1</nonat><interface>wan</interface>` +
  '<source_net>192.0.2.0/24</source_net><source_not>0</source_not><destination_net>198.51.100.0/24</destination_net>' +
  '<destination_not>1</destination_not><target/><log>0</log><description>hidden rule</description></rule>' +
  '</snatrules></Filter></Firewall></OPNsense></opnsense>';
function snatMode(mode: string) {
  const posts: string[] = [];
  let configReads = 0;
  const client = {
    async search(path: string, body?: any) { return (this as any).post(path, body); },
    async post(path: string) {
      posts.push(path);
      if (path === '/firewall/source_nat/search_rule') {
        return { rows: [{ uuid: 'automatic_wan', is_automatic: true, interface: 'wan', description: 'Auto created rule', enabled: '1' }] };
      }
      if (path.includes('/del_rule/')) return { result: 'deleted' };
      if (path.endsWith('/apply')) return { status: 'OK\n\n' };
      return {};
    },
    async get(path: string) {
      if (path === '/firewall/source_nat/get') return { filter: { general: { snat_mode: { [mode]: { selected: 1 } } } } };
      throw new OPNSenseAPIError('Endpoint not found', 404);
    },
    async getBinary() { configReads++; return Buffer.from(MODEL_XML); },
  };
  return { client, posts, configReads: () => configReads };
}

describe('NATResource from 26.1.11 in automatic mode', () => {
  it('reads the model rules with their uuid from config.xml', async () => {
    const l = new LegacyNat({ getBinary: async () => Buffer.from(MODEL_XML) } as any, null);
    expect((await l.read()).modelOutbound).toEqual([{ uuid: MODEL_UUID, enabled: false, interface: 'wan',
      source_net: '192.0.2.0/24', source_port: '', destination_net: '!198.51.100.0/24', destination_port: '',
      target: '', nonat: true, log: false, description: 'hidden rule' }]);
  });
  it('lists the manual rules the API hides, marked inactive', async () => {
    const rules = await new NATResource(snatMode('automatic').client as any).listOutboundRules();
    expect(rules.map(r => [r.uuid, r.inactive ?? false])).toEqual([['automatic_wan', false], [MODEL_UUID, true]]);
  });
  it('deletes a hidden rule by description', async () => {
    const { client, posts } = snatMode('automatic');
    await new NATResource(client as any).deleteOutboundRule('hidden rule');
    expect(posts).toContain(`/firewall/source_nat/del_rule/${MODEL_UUID}`);
  });
  it('does not read config.xml in hybrid mode, where the API lists everything', async () => {
    const m = snatMode('hybrid');
    expect((await new NATResource(m.client as any).listOutboundRules()).map(r => r.uuid)).toEqual(['automatic_wan']);
    expect(m.configReads()).toBe(0);
  });
});
