// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Every write tool against OPNsense's own models, on every supported release.
// OPNsense answers "saved" to a field it does not have, so a wrong field name
// looks like a success; the stand-in here notices it. Each tool runs with all
// its arguments, with every listed value, and once without each optional
// argument: what is sent must then differ, or the argument does nothing.
import { describe, it, expect } from '@jest/globals';
import { FEATURES, FIREWALL_WRITE_TOOLS } from '../../src/features/index.js';
import { featureHarness } from '../helpers/feature-harness.js';
import { modelFirewall, RELEASES } from '../helpers/model-firewall.js';

type Fw = ReturnType<typeof modelFirewall>;
type Args = Record<string, any>;
interface Case {
  /** The model the tool writes; the case is left out on a release without it. */
  model: string;
  /** Puts items on the firewall and returns the arguments: all the tool has. */
  args: (fw: Fw) => Args;
  /** Arguments that go with a value of `<argument>=<value>`, or null: the tool must refuse it, with this message. */
  values?: Record<string, Args | RegExp>;
  /** Arguments that need not change what is sent, with the reason. */
  same?: Record<string, string>;
  /** Values that OPNsense takes only from a release on; before it, the tool must give OPNsense's refusal. */
  since?: Record<string, string>;
  /** More calls: changes to the arguments, and the message when the tool must refuse them. */
  also?: [Args, RegExp?][];
}

const uuid = (n: number) => `10000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const DOMAIN = { hostname: 'www', domain: 'example.com', server: '0.0.0.0' };

const backend = (fw: Fw) => {
  const web = fw.add('haproxy/settings/server', { id: 'a1.1', name: 'web1', address: '192.0.2.11', port: '80', mode: 'active' });
  return { web, backend: fw.add('haproxy/settings/backend', { name: 'web', linkedServers: web }) };
};
const frontend = (fw: Fw) => {
  const b = backend(fw);
  const acl = fw.add('haproxy/settings/acl', { name: 'is_app', expression: 'path_beg', path_beg: '/app' });
  const action = fw.add('haproxy/settings/action', { name: 'first', type: 'use_backend', use_backend: b.backend, linkedAcls: acl });
  return { ...b, acl, action, frontend: fw.add('haproxy/settings/frontend', { name: 'https', bind: '192.0.2.1:443', linkedActions: action }) };
};
const NO_CONDITION = /custom_acl/;
const ACL_VALUES = { 'expression=connslots': NO_CONDITION, 'expression=queue': NO_CONDITION, 'expression=src': { value: '192.0.2.0/24' }, 'expression=src_port': { value: '443' }, 'expression=nbsrv': { value: '2' } };
const BALANCE = { 'balance=hdr': /OPNsense has no "hdr"/, 'balance=first': /OPNsense has no "first"/ };
const ACTION_VALUES = {
  'type=use_backend': { backend: 'web' },
  ...Object.fromEntries(Object.entries({
    'http-request_set-var': 'txn.host req.hdr(host)', 'http-request_deny': undefined, 'http-request_tarpit': undefined,
    'tcp-request_content_accept': undefined, 'tcp-request_content_reject': undefined, 'tcp-request_content_use-server': 'web1',
    'tcp-request_inspect-delay': '5s', redirect: 'scheme https', del_header: 'X-Name', 'http-response_del-header': 'X-Name',
    replace_header: 'X-Name (.*) y', replace_value: 'X-Name (.*) y', 'http-request_auth': 'realm x', 'http-request_capture': 'req.hdr(host) len 20',
    'http-request_track-sc': '0 src',
  }).map(([type, value]) => [`type=${type}`, { value, backend: undefined }])),
};
const rule = (fw: Fw) => ({ category: fw.add('firewall/category/item', { name: 'lab' }), uuid: fw.add('firewall/filter/rule', { interface: 'wan', description: 'old', sequence: '10', protocol: 'TCP' }) });
const certificate = (fw: Fw) => {
  const account = uuid(1), validation = uuid(2);
  fw.add('acmeclient/actions/', { name: 'account', type: 'configd_restart_gui' }, account);
  fw.add('acmeclient/actions/', { name: 'validation', type: 'configd_restart_gui' }, validation);
  return fw.add('acmeclient/settings/certificate', { name: 'www.example.net', account, validationMethod: validation });
};
const monitTest = (fw: Fw) => fw.add('monit/settings/test', { name: 'cpu', type: 'SystemResource', condition: 'cpu usage is greater than 75%', action: 'alert' });

const CASES: Record<string, Case> = {
  acme_update_certificate: { model: 'acmeclient/settings/certificate', args: fw => ({ uuid: certificate(fw), renew_interval: '30', restart_actions: [uuid(1)], auto_renewal: false, enabled: false, description: 'x' }) },
  acme_add_action: { model: 'acmeclient/actions/', args: () => ({ name: 'restart', type: 'configd_restart_haproxy', enabled: false, description: 'x' }) },
  acme_delete_action: { model: 'acmeclient/actions/', args: fw => ({ uuid: fw.add('acmeclient/actions/', { name: 'x', type: 'configd_restart_gui' }) }) },
  create_kea_reservation: { model: 'kea/dhcpv4/reservation', args: () => ({ ip: '192.0.2.50', mac: '02:00:00:00:00:01', hostname: 'pc', description: 'x', subnet: '192.0.2.0/24' }), same: { subnet: 'found from the address too' } },
  delete_kea_reservation: { model: 'kea/dhcpv4/reservation', args: fw => { fw.add('kea/dhcpv4/reservation', { subnet: SUBNET(fw), ip_address: '192.0.2.50', hw_address: '02:00:00:00:00:01' }); return { reservation: '192.0.2.50' }; } },
  update_dnsbl_allowlist: { model: 'unbound/settings/dnsbl', args: fw => { fw.add('unbound/settings/dnsbl', { description: 'default', allowlists: 'old\\.example$,(.*\\.)?old\\.example$' }); return { policy: 'default', addDomains: ['new.example'], addPatterns: ['.*\\.example\\.org'], removeDomains: ['old.example'] }; }, same: { policy: 'there is one policy' }, also: [[{ removePatterns: ['old\\.example$'], removeDomains: undefined }]] },
  block_domain: { model: 'unbound/settings/hostoverride', args: () => ({ domain: 'ads.example.com', description: 'x' }) },
  unblock_domain: { model: 'unbound/settings/hostoverride', args: fw => { fw.add('unbound/settings/hostoverride', DOMAIN); return { domain: 'www.example.com' }; } },
  block_multiple_domains: { model: 'unbound/settings/hostoverride', args: () => ({ domains: ['a.example.com', 'example.net'], description: 'x' }) },
  apply_blocklist_category: { model: 'unbound/settings/hostoverride', args: () => ({ category: 'ads' }) },
  toggle_blocklist_entry: { model: 'unbound/settings/hostoverride', args: fw => ({ uuid: fw.add('unbound/settings/hostoverride', DOMAIN) }) },
  add_dnsbl_subscription: { model: 'unbound/settings/dnsbl', args: () => ({ list_key: 'oisd1', description: 'x' }), also: [[{ target_uuid: uuid(3), description: undefined }]] },
  remove_dnsbl_subscription: { model: 'unbound/settings/dnsbl', args: fw => ({ list_key: 'oisd1', target_uuid: fw.add('unbound/settings/dnsbl', { description: 'x', type: 'oisd1,hgz003' }) }) },
  update_dnsbl_subscription: { model: 'unbound/settings/dnsbl', args: fw => ({ target_uuid: fw.add('unbound/settings/dnsbl', { description: 'x', type: 'oisd1' }), list_keys: ['hgz003'], enabled: false, description: 'y' }) },
  create_firewall_alias: { model: 'firewall/alias/item', args: () => ({ name: 'lab', type: 'host', content: ['192.0.2.1'], description: 'x', enabled: false }) },
  update_firewall_alias: { model: 'firewall/alias/item', args: fw => { fw.add('firewall/alias/item', { name: 'lab', type: 'host', content: '192.0.2.1' }); return { alias: 'lab', addEntries: ['192.0.2.2'], removeEntries: ['192.0.2.1'], description: 'x', enabled: false }; }, also: [[{ content: ['192.0.2.7'], addEntries: undefined, removeEntries: undefined }]] },
  delete_firewall_alias: { model: 'firewall/alias/item', args: fw => { fw.add('firewall/alias/item', { name: 'lab', type: 'host' }); return { alias: 'lab' }; } },
  create_firewall_rule: {
    model: 'firewall/filter/rule',
    args: fw => { rule(fw); return { action: 'block', interface: ['wan', 'lan'], direction: 'out', quick: false, sequence: 20, ipprotocol: 'inet6', protocol: 'udp', source: '192.0.2.1', sourcePort: '1024-2048', sourceNot: true, destination: 'lan', destinationNot: true, destinationPort: '53', description: 'x', categories: ['lab'], enabled: false }; },
    since: { 'direction=any': '26.1' }, also: [[{ interface: undefined, floating: true }]],
  },
  create_firewall_preset: { model: 'firewall/filter/rule', args: () => ({ preset: 'allow-ssh', interface: 'wan', source: '192.0.2.1', destination: '192.0.2.2', description: 'x' }) },
  update_firewall_rule: {
    model: 'firewall/filter/rule',
    args: fw => { const { uuid: id } = rule(fw); return { uuid: id, enabled: false, description: 'x', interface: ['lan', 'opt1'], direction: 'out', quick: false, sequence: 30, categories: ['lab'], source: '192.0.2.1', destination: '192.0.2.2', ipprotocol: 'inet6', sourceNot: true, destinationNot: true, sourcePort: '1024', destinationPort: '53', log: true }; },
    since: { 'direction=any': '26.1' }, also: [[{ interface: undefined, floating: true }]],
  },
  delete_firewall_rule: { model: 'firewall/filter/rule', args: fw => ({ uuid: rule(fw).uuid }) },
  toggle_firewall_rule: { model: 'firewall/filter/rule', args: fw => ({ uuid: rule(fw).uuid }) },
  toggle_firewall_rule_log: { model: 'firewall/filter/rule', args: fw => ({ uuid: rule(fw).uuid, enable: true }), same: { enable: 'turned on by default' } },
  move_firewall_rule: { model: 'firewall/filter/rule', args: fw => { const { uuid: id } = rule(fw); return { uuid: fw.add('firewall/filter/rule', { interface: 'wan', sequence: '20' }), before: id }; } },
  create_firewall_category: { model: 'firewall/category/item', args: () => ({ name: 'new', color: 'ff0000' }) },
  delete_firewall_category: { model: 'firewall/category/item', args: fw => { rule(fw); return { category: 'lab' }; } },
  haproxy_backend_create: { model: 'haproxy/settings/backend', args: () => ({ name: 'api', mode: 'tcp', balance: 'leastconn', servers: [{ name: 'a', address: '192.0.2.21', port: 80, ssl: true, verify: 'none' }], description: 'x' }), values: BALANCE },
  haproxy_backend_update: { model: 'haproxy/settings/backend', args: fw => ({ uuid: backend(fw).backend, name: 'new', mode: 'tcp', balance: 'leastconn', description: 'x', enabled: false }), values: BALANCE },
  haproxy_backend_delete: { model: 'haproxy/settings/backend', args: fw => ({ uuid: backend(fw).backend }) },
  haproxy_server_add: { model: 'haproxy/settings/server', args: fw => { const { backend: id } = backend(fw); return { backend: id, name: 'web2', address: '192.0.2.12', port: 443, ssl: true, sslVerify: false, sslSNI: 'web.example.net', sslCA: 'Lab CA', weight: 10, backup: true, enabled: false, checkEnabled: true, checkInterval: 5000, maxConnections: 100 }; }, same: { checkEnabled: 'on by default' } },
  haproxy_server_update: { model: 'haproxy/settings/server', args: fw => ({ uuid: backend(fw).web, name: 'new', address: '192.0.2.12', port: 443, ssl: true, sslVerify: false, sslSNI: 'web.example.net', sslCA: 'Lab CA', weight: 10, backup: true, enabled: false, maxConnections: 100 }), also: [[{ checkEnabled: true }]] },
  haproxy_server_delete: { model: 'haproxy/settings/server', args: fw => ({ uuid: backend(fw).web }) },
  haproxy_frontend_create: { model: 'haproxy/settings/frontend', args: fw => { backend(fw); return { name: 'new', bind: '192.0.2.1:8443', ssl: true, certificates: ['web cert'], mode: 'http', backend: 'web', acls: [{ name: 'api', expression: 'path_beg', value: '/api' }], description: 'x' }; } },
  haproxy_frontend_update: { model: 'haproxy/settings/frontend', args: fw => { const f = frontend(fw); return { uuid: f.frontend, name: 'new', bind: '192.0.2.1:8443', ssl: true, certificates: ['web cert'], mode: 'tcp', backend: 'web', description: 'x', enabled: false }; }, also: [[{ tcpInspectDelay: 5 }, /haproxy_action_create/]] },
  haproxy_frontend_delete: { model: 'haproxy/settings/frontend', args: fw => ({ uuid: frontend(fw).frontend }) },
  haproxy_acl_create: { model: 'haproxy/settings/acl', args: fw => ({ frontend: frontend(fw).frontend, name: 'new', expression: 'path_beg', value: '/api', negate: true }), values: ACL_VALUES },
  haproxy_acl_update: { model: 'haproxy/settings/acl', args: fw => ({ uuid: frontend(fw).acl, name: 'new', expression: 'path_end', value: '/api', negate: true }), values: ACL_VALUES, also: [[{ enabled: false }]] },
  haproxy_acl_delete: { model: 'haproxy/settings/acl', args: fw => ({ uuid: frontend(fw).acl }) },
  haproxy_action_create: { model: 'haproxy/settings/action', args: fw => ({ frontend: frontend(fw).frontend, type: 'set_header', value: 'X-Name y', aclNames: ['is_app'], operator: 'unless' }), values: ACTION_VALUES, also: [[{ aclNames: undefined, operator: undefined, condition: 'if is_app' }]] },
  haproxy_action_update: { model: 'haproxy/settings/action', args: fw => ({ uuid: frontend(fw).action, type: 'set_header', value: 'X-Name y', aclNames: ['is_app'], operator: 'unless' }), values: ACTION_VALUES, same: { aclNames: 'the item has this one already' }, also: [[{ aclNames: undefined, operator: undefined, condition: 'unless is_app' }]], since: { 'enabled=false': '26.1' } },
  haproxy_action_delete: { model: 'haproxy/settings/action', args: fw => ({ uuid: frontend(fw).action }) },
  haproxy_certificate_create: { model: 'trust/cert/', args: () => ({ name: 'web', type: 'selfsigned', cn: 'web.example.net', san: ['www.example.net'] }), values: { 'type=acme': /ACME/, 'type=import': { cn: undefined, san: undefined, certificate: 'PEM', key: 'PEM' } }, also: [[{ type: 'import', cn: undefined, san: undefined, certificate: 'PEM', key: 'PEM', ca: 'PEM' }]] },
  interface_update_config: { model: 'interfaces/assignment/item', args: fw => { fw.add('interfaces/assignment/item', { if: 'vtnet0', descr: 'WAN', enable: '1', blockpriv: '0', blockbogons: '0' }, 'wan'); return { interfaceName: 'wan', blockpriv: '1', blockbogons: '1', enable: '0', descr: 'Uplink', mtu: '1400' }; } },
  monit_add_service: { model: 'monit/settings/service', args: fw => ({ name: 'web', type: 'host', enabled: false, description: 'x', address: '192.0.2.1', path: '/tmp/x', tests: [monitTest(fw)], depends: [fw.add('monit/settings/service', { name: 'other', type: 'system' })] }) },
  monit_update_service: { model: 'monit/settings/service', args: fw => ({ uuid: fw.add('monit/settings/service', { name: 'web', type: 'host', enabled: '1' }), enabled: false, description: 'x', address: '192.0.2.1', path: '/tmp/x', tests: [monitTest(fw)] }) },
  monit_delete_service: { model: 'monit/settings/service', args: fw => ({ uuid: fw.add('monit/settings/service', { name: 'web', type: 'host' }) }) },
  monit_add_test: { model: 'monit/settings/test', args: () => ({ name: 'mem', type: 'SystemResource', condition: 'memory usage is greater than 75%', action: 'exec', path: '/tmp/x' }) },
  monit_update_test: { model: 'monit/settings/test', args: fw => ({ uuid: monitTest(fw), condition: 'cpu usage is greater than 90%', action: 'exec', path: '/tmp/x' }) },
  monit_delete_test: { model: 'monit/settings/test', args: fw => ({ uuid: monitTest(fw) }) },
  monit_add_alert: { model: 'monit/settings/alert', args: () => ({ recipient: 'a@example.net', enabled: false, events: ['timeout', 'status'], not_on: true, format: 'Subject: x', reminder: '10', description: 'x' }) },
  monit_update_alert: { model: 'monit/settings/alert', args: fw => ({ uuid: fw.add('monit/settings/alert', { recipient: 'a@example.net', enabled: '1' }), enabled: false, events: ['timeout'], not_on: true, format: 'Subject: x', reminder: '10', description: 'x' }) },
  monit_delete_alert: { model: 'monit/settings/alert', args: fw => ({ uuid: fw.add('monit/settings/alert', { recipient: 'a@example.net' }) }) },
  nat_create_outbound_rule: { model: 'firewall/sourcenat/rule', args: () => ({ interface: 'wan', source_net: '192.0.2.0/24', destination_net: 'any', target: '192.0.2.9', nonat: '0', description: 'x', enabled: '0' }), same: { nonat: 'off by default' } },
  nat_delete_outbound_rule: { model: 'firewall/sourcenat/rule', args: fw => ({ uuid: fw.add('firewall/sourcenat/rule', { interface: 'wan', description: 'x' }) }), also: [[{ uuid: undefined, description: 'x' }]] },
  nat_create_port_forward: { model: 'firewall/dnat/rule', args: () => ({ interface: 'wan', protocol: 'tcp', destination_port: '8000-8010', target: '192.0.2.10', local_port: '9000', allow_traffic: true, description: 'x', enabled: '0' }) },
  nat_delete_port_forward: { model: 'firewall/dnat/rule', args: fw => ({ uuid: fw.add('firewall/dnat/rule', { sequence: '1' }) }) },
  update_gateway: { model: 'routing/settings/gateway', args: fw => { fw.add('routing/settings/gateway', { name: 'WAN_GW' }); return { gateway: 'WAN_GW', disabled: true, monitor: '192.0.2.1', monitorDisable: false, priority: 10, weight: 2, forceDown: true, defaultGateway: true, description: 'x', latencyLow: 100, latencyHigh: 200, lossLow: 5, lossHigh: 10 }; } },
  create_gateway_group: { model: 'routing/groupsettings/', args: () => ({ name: 'Both', tiers: [['WAN_GW'], ['WAN2_GW']], trigger: 'downloss', poolOptions: 'round-robin', description: 'x' }) },
  update_gateway_group: { model: 'routing/groupsettings/', args: fw => { fw.add('routing/groupsettings/', { name: 'Both', item: 'WAN_GW' }); return { group: 'Both', name: 'New', tiers: [['WAN_GW'], ['WAN2_GW']], trigger: 'downloss', poolOptions: 'round-robin', description: 'x' }; } },
  delete_gateway_group: { model: 'routing/groupsettings/', args: fw => { fw.add('routing/groupsettings/', { name: 'Both', item: 'WAN_GW' }); return { group: 'Both' }; } },
  create_vlan: { model: 'interfaces/vlansettings/item', args: () => ({ interface: 'vtnet0', tag: '100', description: 'x', pcp: '3' }) },
  update_vlan: { model: 'interfaces/vlansettings/item', args: fw => { fw.add('interfaces/vlansettings/item', { if: 'vtnet0', tag: '100', vlanif: 'vlan01' }); return { tag: '100', description: 'x', interface: 'vtnet0' }; }, same: { interface: 'the tag is on one interface only' } },
  delete_vlan: { model: 'interfaces/vlansettings/item', args: fw => { fw.add('interfaces/vlansettings/item', { if: 'vtnet0', tag: '100', vlanif: 'vlan01' }); return { tag: '100', interface: 'vtnet0' }; }, same: { interface: 'the tag is on one interface only' } },
};
const SUBNET = (fw: Fw) => fw.add('firewall/category/item', { name: 'stands for the subnet' }, uuid(9));

// Write tools that store nothing in a model, with what they do instead.
const NO_MODEL: Record<string, string> = {
  acme_renew_certificate: 'starts a job', acme_sign_certificate: 'starts a job', acme_revoke_certificate: 'starts a job',
  alias_table_add: 'pf table', alias_table_remove: 'pf table', alias_table_flush: 'pf table', clear_firewall_states: 'pf states',
  control_service: 'service action', haproxy_service_control: 'service action', reload_interface: 'interface action', delete_route: 'kernel route',
  create_snapshot: 'boot environment', delete_snapshot: 'boot environment', update_firmware: 'package manager', restore_backup: 'whole configuration',
  nat_set_mode: 'one general setting', nat_apply_changes: 'apply only', macro_play: 'calls other endpoints as recorded',
  iac_apply_deployment: 'its resources are checked in tests/features/iac', iac_destroy_deployment: 'its resources are checked in tests/features/iac',
  ssh_reload_firewall: 'SSH', ssh_backup_config: 'SSH', ssh_restore_config: 'SSH',
};

// Stored, and used from then on or by a later call.
const APPLIES_NOTHING = ['create_firewall_category', 'delete_firewall_category', 'haproxy_acl_create', 'haproxy_certificate_create'];

const TOOL = new Map(FEATURES.flatMap(feature => feature.tools.map(t => [t.name, { feature, schema: t.inputSchema as any }] as const)));

it('every write tool has a case, or a reason why it stores nothing in a model', () => {
  expect([...FIREWALL_WRITE_TOOLS].filter(t => !(t in CASES) && !(t in NO_MODEL))).toEqual([]);
  expect([...Object.keys(CASES), ...Object.keys(NO_MODEL)].filter(t => !TOOL.has(t))).toEqual([]);
});

describe.each(RELEASES)('on OPNsense %s', release => {
  const run = async (tool: string, change: Args, applied?: unknown) => {
    const fw = modelFirewall(release, {
      'GET /trust/cert/search': { rows: [{ uuid: uuid(5), refid: '6750abcd', descr: 'web cert' }] },
      'GET /haproxy/settings/getServer': { server: { sslCA: { '6750ca01': { value: 'Lab CA', selected: 0 } } } },
      'GET /interfaces/assignment/pending': { status: 'ok' },
      'GET /kea/dhcpv4/searchSubnet': { rows: [{ uuid: uuid(9), subnet: '192.0.2.0/24' }] },
    });
    if (tool.includes('kea') && tool.startsWith('create')) SUBNET(fw);
    if (tool === 'add_dnsbl_subscription') fw.add('unbound/settings/dnsbl', { description: 'x', type: 'hgz003' }, uuid(3));
    const given = CASES[tool].args(fw);
    const args = Object.fromEntries(Object.entries({ ...given, ...change }).filter(([, v]) => v !== undefined));
    const api = applied === undefined ? fw.api
      : new Proxy(fw.api, { get: (all, request) => /^POST .*\/(reconfigure|apply|dnsbl)$/.test(String(request)) ? applied : all[String(request)] });
    const h = featureHarness(TOOL.get(tool)!.feature, { api });
    let error = '', text = '';
    try { const r = await h.call(tool, args); text = JSON.stringify(r.content); if (r.isError) error = text; } catch (e) { error = (e as Error).message; }
    const sent = h.requests.filter(r => r.method === 'POST');
    return { given, error, text, applies: sent.some(q => /\/(reconfigure|apply|dnsbl)$/.test(q.path)), unknown: fw.unknown, refused: fw.refused, sent: JSON.stringify(sent) };
  };
  const good = (r: Awaited<ReturnType<typeof run>>) => ({ error: r.error, unknown: r.unknown, refused: r.refused });
  const GOOD = { error: '', unknown: [], refused: [] };
  const here = Object.keys(CASES).filter(t => modelFirewall(release).has(CASES[t].model));

  it.each(here)('%s', async tool => {
    const { schema } = TOOL.get(tool)!;
    const all = await run(tool, {});
    expect(good(all)).toEqual(GOOD);
    expect(all.sent).not.toBe('[]');
    for (const [name, property] of Object.entries<any>(schema.properties)) {
      const listed = property.enum ?? Object.keys(CASES[tool].since ?? {}).filter(k => k.startsWith(`${name}=`)).map(k => JSON.parse(k.split('=')[1]));
      for (const value of listed) {
        const extra = CASES[tool].values?.[`${name}=${value}`] ?? {};
        const r = await run(tool, { ...(extra instanceof RegExp ? {} : extra), [name]: value });
        if (parseFloat(release) < parseFloat(CASES[tool].since?.[`${name}=${value}`] ?? '0')) {
          expect({ value, error: r.error }).toEqual({ value, error: expect.stringMatching(/is not in list|on this OPNsense release/) });
          continue;
        }
        if (extra instanceof RegExp) expect({ [`${name}=${value}`]: r.error, sent: r.sent }).toEqual({ [`${name}=${value}`]: expect.stringMatching(extra), sent: '[]' });
        else expect({ [`${name}=${value}`]: good(r) }).toEqual({ [`${name}=${value}`]: GOOD });
      }
      if (schema.required?.includes(name) || !(name in all.given) || CASES[tool].same?.[name]) continue;
      const without = await run(tool, { [name]: undefined });
      if (without.sent === all.sent) throw new Error(`${tool}: the argument ${name} changes nothing that is sent`);
    }
    for (const [change, refusal] of CASES[tool].also ?? []) {
      const r = await run(tool, change);
      if (refusal) expect({ change, error: r.error }).toEqual({ change, error: expect.stringMatching(refusal) });
      else expect({ change, ...good(r) }).toEqual({ change, ...GOOD });
    }
  });

  it.each(here)('%s says when OPNsense saved the change but did not apply it', async tool => {
    const r = await run(tool, {}, { status: 'failed', status_msg: 'the lab said no' });
    if (r.applies) expect(r.error || r.text).toMatch(/not applied|did not apply|applying .* failed|not activated|still pending/i);
    else expect(APPLIES_NOTHING).toContain(tool);
  });
});

it('every argument of a write tool is used in its case', () => {
  const fw = modelFirewall('26.7');
  const unused = Object.keys(CASES).flatMap(tool => {
    const used = new Set([...Object.keys(CASES[tool].args(modelFirewall(fw.has(CASES[tool].model) ? '26.7' : '25.7'))), ...Object.values(CASES[tool].values ?? {}).flatMap(v => Object.keys(v)), ...(CASES[tool].also ?? []).flatMap(([v]) => Object.keys(v)), ...Object.keys(CASES[tool].since ?? {}).map(k => k.split('=')[0])]);
    return Object.keys(TOOL.get(tool)!.schema.properties).filter(p => !used.has(p)).map(p => `${tool}.${p}`);
  });
  expect(unused).toEqual([]);
});
