// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import { HAProxyResource, ACTION_TYPES, ACL_EXPRESSION_TYPES } from '../../../src/resources/services/haproxy/index.js';
import { haproxyFirewall } from '../../helpers/haproxy-firewall.js';

const UNKNOWN = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';

function setup(plugin: 4 | 5 = 5) {
  const fw = haproxyFirewall(plugin);
  const web = fw.add('server', { name: 'web1' });
  const backend = fw.add('backend', { name: 'web', description: 'keep', enabled: '0', algorithm: 'source', healthCheckEnabled: '1', linkedServers: web });
  const first = fw.add('action', { name: 'first', type: 'use_backend', use_backend: backend });
  const frontend = fw.add('frontend', { name: 'https', bind: '192.0.2.1:443', mode: 'http', ssl_enabled: '1', description: 'keep', linkedActions: first });
  const acl = fw.add('acl', { name: 'is_app', expression: 'hdr', hdr: 'app.example.net', negate: '0' });
  return { fw, ha: new HAProxyResource(fw.client), web, backend, first, frontend, acl };
}

describe('backends (#253)', () => {
  it('an update changes only what is given', async () => {
    const t = setup();
    const before = t.fw.data(t.backend);
    await t.ha.updateBackend(t.backend, { balance: 'leastconn' });
    expect(t.fw.data(t.backend)).toEqual({ ...before, algorithm: 'leastconn' });
  });

  it('an added server is linked after those already there, and applied', async () => {
    const t = setup();
    const { uuid } = await t.ha.addServerToBackend(t.backend, { name: 'web2', address: '192.0.2.12', port: 80 });
    expect(t.fw.data(t.backend)?.linkedServers).toBe(`${t.web},${uuid}`);
    expect(t.fw.posts.at(-1)).toBe('/haproxy/service/reconfigure');
    expect(t.fw.unknown).toEqual([]);
  });

  it('takes the CA of a server by name or refid, and stores the refid', async () => {
    const t = setup();
    const add = async (sslCA: string) => t.fw.data((await t.ha.addServerToBackend(t.backend, { name: 'web2', address: '192.0.2.12', port: 443, ssl: true, sslCA })).uuid)?.sslCA;
    expect(await add('Lab CA')).toBe('6750ca01');
    expect(await add('6750ca02')).toBe('6750ca02');
    expect(await add('Example, Inc. CA')).toBe('6750ca02');
    expect(await add('Lab CA, 6750ca02')).toBe('6750ca01,6750ca02');
    await expect(add(UNKNOWN)).rejects.toThrow(/no CA matches.*Lab CA \(6750ca01\)/);
    await t.ha.updateServer(t.web, { sslCA: 'Lab CA' });
    expect(t.fw.data(t.web)?.sslCA).toBe('6750ca01');
  });

  it('a server with an unknown CA leaves no backend behind', async () => {
    const t = setup();
    const servers = [{ name: 's', address: '192.0.2.12', port: 443, ssl: true, sslCA: 'nope' }];
    await expect(t.ha.createBackend({ name: 'half', mode: 'http', balance: 'roundrobin', servers } as any)).rejects.toThrow(/no CA matches/);
    expect(t.fw.posts).toEqual([]);
  });

  it('knows a server with TLS whose certificate is not checked', async () => {
    const t = setup();
    const old = t.fw.add('server', { name: 'old', ssl: '0', sslVerify: '0' });
    expect(await t.ha.uncheckedTls(old)).toBe(false);
    await t.ha.updateServer(old, { ssl: true });
    expect(await t.ha.uncheckedTls(old)).toBe(true);
    await t.ha.updateServer(old, { sslVerify: true });
    expect(await t.ha.uncheckedTls(old)).toBe(false);
  });

  it.each([[undefined, '1'], [true, '1'], [false, '0']])('checks the certificate of a new server unless told not to: %s', async (sslVerify, stored) => {
    const t = setup();
    const { uuid } = await t.ha.addServerToBackend(t.backend, { name: 'web2', address: '192.0.2.12', port: 443, ssl: true, sslVerify });
    expect(t.fw.data(uuid)).toMatchObject({ ssl: '1', sslVerify: stored });
  });

  it('create links its servers', async () => {
    const t = setup();
    const { uuid } = await t.ha.createBackend({
      name: 'api', mode: 'http', balance: 'roundrobin',
      servers: [{ name: 'a', address: '192.0.2.21', port: 80 }, { name: 'b', address: '192.0.2.22', port: 80 }],
    });
    expect(t.fw.data(uuid)?.linkedServers.split(',')).toHaveLength(2);
    expect(t.fw.unknown).toEqual([]);
  });

  it('refuses an unknown backend, without leaving a server behind', async () => {
    const t = setup();
    await expect(t.ha.updateBackend(UNKNOWN, { name: 'x' })).rejects.toThrow(/no backend with uuid/);
    await expect(t.ha.addServerToBackend(UNKNOWN, { name: 'x', address: '192.0.2.1', port: 80 })).rejects.toThrow(/no backend with uuid/);
    expect(t.fw.posts).toEqual([]);
  });

  it('deleting a server takes it out of its backend', async () => {
    const t = setup();
    await t.ha.deleteServer(t.web);
    expect(t.fw.data(t.backend)?.linkedServers).toBe('');
    expect(t.fw.count('server')).toBe(0);
  });

  it('refuses balancing OPNsense does not have, and reports a failed apply', async () => {
    const t = setup();
    await expect(t.ha.updateBackend(t.backend, { balance: 'first' })).rejects.toThrow(/OPNsense has no "first"/);
    t.fw.failApply();
    await expect(t.ha.updateBackend(t.backend, { description: 'x' })).rejects.toThrow(/did not apply/);
  });
});

describe('frontends', () => {
  it('an update changes only what is given', async () => {
    const t = setup();
    const before = t.fw.data(t.frontend);
    await t.ha.updateFrontend(t.frontend, { bind: '192.0.2.2:443' });
    expect(t.fw.data(t.frontend)).toEqual({ ...before, bind: '192.0.2.2:443' });
  });

  it('ssl needs a certificate: given now, or stored already', async () => {
    const t = setup();
    const make = (bindOptions: object) => t.ha.createFrontend({ name: 'tls', bind: '192.0.2.1:8443', mode: 'http', backend: 'web', bindOptions });
    await expect(make({ ssl: true })).rejects.toThrow(/at least one certificate/);
    await expect(make({ ssl: true, certificates: [] })).rejects.toThrow(/at least one certificate/);
    await expect(t.ha.updateFrontend(t.frontend, { bindOptions: { ssl: true } })).rejects.toThrow(/at least one certificate/);
    expect(t.fw.posts).toEqual([]);
    const { uuid } = await make({ ssl: false, certificates: ['web cert'] });
    await t.ha.updateFrontend(uuid, { bindOptions: { ssl: true } });
    expect(t.fw.data(uuid)).toMatchObject({ ssl_enabled: '1', ssl_certificates: '6750abcd' });
    // Set in the web interface.
    const byDefault = t.fw.add('frontend', { name: 'def', ssl_enabled: '0', ssl_default_certificate: '6750abcd' });
    await t.ha.updateFrontend(byDefault, { bindOptions: { ssl: true } });
    expect(t.fw.data(byDefault)?.ssl_enabled).toBe('1');
  });

  it('create resolves the backend and certificate by name', async () => {
    const t = setup();
    const { uuid } = await t.ha.createFrontend({
      name: 'new', bind: '192.0.2.1:8443', mode: 'http', backend: 'web', bindOptions: { ssl: true, certificates: ['web cert'] },
      acls: [{ name: 'new_acl', expression: 'path_beg', value: '/api' }],
    });
    expect(t.fw.data(uuid)).toMatchObject({ defaultBackend: t.backend, ssl_enabled: '1', ssl_certificates: '6750abcd' });
    expect(t.fw.unknown).toEqual([]);
    await expect(t.ha.updateFrontend(uuid, { backend: 'nope' })).rejects.toThrow(/no HAProxy backend is named "nope"/);
    await expect(t.ha.updateFrontend(uuid, { tcpInspectDelay: 5 })).rejects.toThrow(/haproxy_action_create/);
  });
});

describe('ACLs (#254)', () => {
  it.each(Object.keys(ACL_EXPRESSION_TYPES).filter(e => !['connslots', 'queue'].includes(e)))('%s is stored as the model has it', async expression => {
    const t = setup();
    const { uuid } = await t.ha.addACLToFrontend(t.frontend, { name: 'a', expression: expression as any, value: '443' });
    expect(t.fw.unknown).toEqual([]);
    const { name: _name, negate: _negate, expression: stored, ...match } = t.fw.data(uuid)!;
    if (!['src_is_local', 'ssl_fc', 'ssl_c_verify'].includes(expression)) expect(match[stored]).toContain(expression === 'ssl_c_used' ? expression : '443');
  });

  it('maps the Host header, equality on ports, and conditions without an option', async () => {
    const t = setup();
    const add = async (expression: any, value: string) => t.fw.data((await t.ha.addACLToFrontend(t.frontend, { name: 'a', expression, value })).uuid);
    expect(await add('hdr_host_end', '.example.net')).toMatchObject({ expression: 'hdr_end', hdr_end: '.example.net' });
    expect(await add('src_port', '443')).toMatchObject({ src_port: '443', src_port_comparison: 'eq' });
    expect(await add('method', 'GET')).toMatchObject({ expression: 'custom_acl', custom_acl: 'method GET' });
    await expect(add('queue', '5')).rejects.toThrow(/custom_acl/);
  });

  it('a new port keeps its comparison', async () => {
    const t = setup();
    const high = t.fw.add('acl', { name: 'high', expression: 'src_port', src_port: '1024', src_port_comparison: 'gt', negate: '0' });
    await t.ha.updateACL(high, { value: '2048' });
    expect(t.fw.data(high)).toMatchObject({ src_port: '2048', src_port_comparison: 'gt' });
    await t.ha.updateACL(t.acl, { expression: 'src_port', value: '443' });
    expect(t.fw.data(t.acl)).toMatchObject({ expression: 'src_port', src_port_comparison: 'eq' });
  });

  it('an update of the value keeps the expression; a new expression needs a value', async () => {
    const t = setup();
    await t.ha.updateACL(t.acl, { value: 'b.example.net' });
    expect(t.fw.data(t.acl)).toEqual({ name: 'is_app', expression: 'hdr', hdr: 'b.example.net', negate: '0' });
    await expect(t.ha.updateACL(t.acl, { expression: 'path_beg' })).rejects.toThrow(/needs its value/);
    await expect(t.ha.updateACL(UNKNOWN, { name: 'x' })).rejects.toThrow(/no acl with uuid/);
  });
});

describe.each([4, 5] as const)('actions, os-haproxy %s.x (#254)', plugin => {
  const VALUES: Record<string, string> = {
    'http-request_set-var': 'txn.host req.hdr(host)', 'http-request_deny': '', 'http-request_tarpit': '',
    'tcp-request_content_accept': '', 'tcp-request_content_reject': '', 'tcp-request_content_use-server': 'web1',
  };

  it.each(Object.keys(ACTION_TYPES))('%s is stored as the model has it, and linked', async type => {
    const t = setup(plugin);
    const { uuid } = await t.ha.addActionToFrontend(t.frontend, { type: type as any, backend: type === 'use_backend' ? 'web' : undefined, value: VALUES[type] ?? 'X-Name (.*) y' });
    expect(t.fw.unknown).toEqual([]);
    expect(t.fw.data(t.frontend)?.linkedActions).toBe(`${t.first},${uuid}`);
  });

  it('stores backend, ACLs by name, and the condition', async () => {
    const t = setup(plugin);
    const two = t.fw.add('acl', { name: 'is_api', expression: 'path_beg', path_beg: '/api' });
    const add = async (more: object) => t.fw.data((await t.ha.addActionToFrontend(t.frontend, { type: 'use_backend', backend: 'web', ...more })).uuid);
    expect(await add({ aclNames: ['is_app'], operator: 'unless' })).toMatchObject({ use_backend: t.backend, linkedAcls: t.acl, testType: 'unless' });
    expect(await add({ condition: 'if is_app or is_api' })).toMatchObject({ linkedAcls: `${t.acl},${two}`, testType: 'if', operator: 'or' });
    await expect(add({ condition: 'if is_app !is_api' })).rejects.toThrow(/Cannot store the condition/);
    expect(await add({ condition: 'unless is_app' })).toMatchObject({ testType: 'unless' });
    expect(await add({ condition: 'unless is_app', operator: 'unless' })).toMatchObject({ testType: 'unless' });
    // Without a word of its own the condition has no say in it.
    expect(await add({ condition: 'is_app', operator: 'unless' })).toMatchObject({ testType: 'unless' });
    // Never the opposite of what the condition says.
    await expect(add({ condition: 'unless is_app', operator: 'if' })).rejects.toThrow(/contradicts the condition/);
    await expect(add({ aclNames: ['nope'] })).rejects.toThrow(/no HAProxy acl is named "nope"/);
  });

  it('an update changes only what is given; deleting unlinks', async () => {
    const t = setup(plugin);
    await t.ha.updateAction(t.first, { aclNames: ['is_app'] });
    expect(t.fw.data(t.first)).toEqual({ name: 'first', type: 'use_backend', use_backend: t.backend, linkedAcls: t.acl });
    await t.ha.updateAction(t.first, { condition: 'unless is_app' });
    await t.ha.updateAction(t.first, { condition: 'is_app' });
    expect(t.fw.data(t.first)?.testType).toBe('unless');
    await expect(t.ha.updateAction(t.first, { condition: 'if is_app', operator: 'unless' })).rejects.toThrow(/contradicts/);
    await t.ha.deleteAction(t.first);
    expect(t.fw.data(t.frontend)?.linkedActions).toBe('');
  });
});

describe('action values', () => {
  const add = async (plugin: 4 | 5, type: any, value?: string) => {
    const t = setup(plugin);
    return t.fw.data((await t.ha.addActionToFrontend(t.frontend, { type, value })).uuid);
  };

  it('are written the way the plugin migrates them', async () => {
    expect(await add(5, 'set_header', 'X-Proto https')).toMatchObject({ type: 'http-request', http_request_action: 'set-header', http_request_option: 'X-Proto https' });
    expect(await add(4, 'set_header', 'X-Proto https')).toMatchObject({ type: 'http-request_set-header', http_request_set_header_name: 'X-Proto', http_request_set_header_content: 'https' });
    expect(await add(5, 'http-request_set-var', 'txn.host src')).toMatchObject({ http_request_option: '(txn.host) src' });
    expect(await add(4, 'http-request_set-var', '(txn.host) src')).toMatchObject({ http_request_set_var_scope: 'txn', http_request_set_var_name: 'host', http_request_set_var_expr: 'src' });
    expect(await add(5, 'tcp-request_inspect-delay', '5s')).toMatchObject({ type: 'tcp-request', tcp_request_action: 'inspect-delay', tcp_request_option: '5s' });
  });

  it('that cannot be stored are refused', async () => {
    await expect(add(5, 'set_header', 'X-Proto')).rejects.toThrow(/<header> <content>/);
    await expect(add(5, 'redirect')).rejects.toThrow(/Value is required/);
    await expect(add(4, 'http-request_deny', 'deny_status 403')).rejects.toThrow(/takes no value/);
  });
});
