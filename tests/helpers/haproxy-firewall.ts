// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// A stand-in for os-haproxy's settings API. Like the real one it ignores
// fields its model does not have (and records them in `unknown`), refuses
// invalid options, creates an item for an unknown uuid, and refuses to delete
// one in use. Fields as in HAProxy.xml: plugin 4.x (25.1, 25.7) and 5.x (26.7).
const words = (s: string) => s.split(' ');
const V4_TYPES = words('use_backend use_server http-request_deny http-request_tarpit http-request_auth http-request_redirect http-request_add-header http-request_set-header http-request_del-header http-request_replace-header http-request_replace-value http-request_set-var http-response_add-header http-response_set-header http-response_del-header tcp-request_content_accept tcp-request_content_reject tcp-request_inspect-delay custom');
const V5_TYPES = words('use_backend use_server http-request http-response tcp-request custom');
const EXPRESSIONS = words('hdr hdr_beg hdr_end hdr_sub hdr_reg path path_beg path_end path_sub path_reg path_dir src src_port src_is_local ssl_fc ssl_fc_sni ssl_c_verify ssl_sni ssl_sni_beg ssl_sni_end ssl_sni_sub ssl_sni_reg nbsrv custom_acl');
const V4_ACTION = words('http_request_auth http_request_redirect http_request_add_header_name http_request_add_header_content http_request_set_header_name http_request_set_header_content http_request_del_header_name http_request_replace_header_name http_request_replace_header_regex http_request_replace_value_name http_request_replace_value_regex http_request_set_var_scope http_request_set_var_name http_request_set_var_expr http_response_add_header_name http_response_add_header_content http_response_set_header_name http_response_set_header_content http_response_del_header_name tcp_request_inspect_delay');
const V5_ACTION = words('enabled http_request_action http_request_option http_response_action http_response_option tcp_request_action tcp_request_option');

const uuidOf = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

export function haproxyFirewall(plugin: 4 | 5 = 5) {
  const fields: Record<string, string[]> = {
    server: words('enabled name description address port mode ssl sslSNI sslVerify sslCA maxConnections weight checkInterval'),
    backend: words('enabled name description mode algorithm linkedServers linkedActions healthCheckEnabled healthCheck checkInterval'),
    frontend: words('enabled name description bind mode defaultBackend ssl_enabled ssl_certificates ssl_default_certificate linkedActions'),
    acl: ['name', 'description', 'negate', 'expression', 'src_port_comparison', ...EXPRESSIONS.filter(e => !['src_is_local', 'ssl_fc', 'ssl_c_verify'].includes(e))],
    action: [...words('name description testType linkedAcls operator type use_backend use_server custom'), ...V4_ACTION, ...(plugin === 5 ? V5_ACTION : [])],
  };
  const options: Record<string, string[]> = {
    'acl.expression': EXPRESSIONS, 'action.type': plugin === 5 ? V5_TYPES : V4_TYPES, 'action.testType': ['if', 'unless'], 'action.operator': ['and', 'or'],
    'backend.algorithm': words('source roundrobin static-rr leastconn uri random'), 'server.mode': words('active backup disabled'),
  };
  // CAs are listed by refid.
  const cas: Record<string, string> = { '6750ca01': 'Lab CA', '6750ca02': 'Example, Inc. CA' };
  const relations: Record<string, string> = {
    'backend.linkedServers': 'server', 'frontend.linkedActions': 'action', 'backend.linkedActions': 'action', 'frontend.defaultBackend': 'backend',
    'action.linkedAcls': 'acl', 'action.use_backend': 'backend', 'action.use_server': 'server',
  };
  const items = new Map<string, { kind: string; data: Record<string, string> }>();
  const unknown: string[] = [];
  const posts: string[] = [];
  let next = 1;
  let applies = true;

  const set = (kind: string, uuid: string, given: Record<string, string>) => {
    const data = { ...items.get(uuid)?.data };
    const validations: Record<string, string> = {};
    for (const [key, value] of Object.entries(given)) {
      const path = `${kind}.${key}`;
      if (!fields[kind].includes(key)) { unknown.push(path); continue; }
      if (typeof value !== 'string') throw new Error(`${path} is not a string`);
      if (options[path] && !options[path].includes(value)) validations[path] = 'Option not in list.';
      if (relations[path]) for (const id of value.split(',').filter(Boolean)) if (items.get(id)?.kind !== relations[path]) validations[path] = `Related ${relations[path]} not found`;
      if (path === 'server.sslCA' && value.split(',').some(v => v && !cas[v])) validations[path] = 'Please select one or more CAs from the list.';
      data[key] = value;
    }
    if (!data.name) validations[`${kind}.name`] = 'A value is required.';
    if (Object.keys(validations).length) return { result: 'failed', validations };
    items.set(uuid, { kind, data });
    return { result: 'saved', uuid };
  };
  // An edit form lists relations and options as candidates, with the chosen ones selected.
  const form = (kind: string, data: Record<string, string>) => Object.fromEntries(fields[kind].map(f => {
    if (`${kind}.${f}` === 'server.sslCA') return [f, Object.fromEntries(Object.entries(cas).map(([id, name]) => [id, { value: name, selected: (data[f] ?? '').split(',').includes(id) ? 1 : 0 }]))];
    const relation = relations[`${kind}.${f}`];
    const candidates = relation ? [...items].filter(([, i]) => i.kind === relation).map(([id]) => id) : options[`${kind}.${f}`];
    const chosen = (data[f] ?? '').split(',');
    return [f, candidates ? Object.fromEntries(candidates.map(c => [c, { value: c, selected: chosen.includes(c) ? 1 : 0 }])) : data[f] ?? ''];
  }));

  const client = {
    get: async (path: string): Promise<any> => {
      if (path === '/trust/cert/search') return { rows: [{ uuid: uuidOf(900), refid: '6750abcd', descr: 'web cert' }] };
      const [, verb, api, uuid] = /^\/haproxy\/settings\/(get|search)([A-Z][a-z]+)(?:\/(.+))?$/.exec(path) ?? [];
      if (verb === 'search') {
        const kind = api.replace(/s$/, '').toLowerCase();
        return { rows: [...items].filter(([, i]) => i.kind === kind).map(([id, i]) => ({ uuid: id, ...i.data })) };
      }
      if (verb !== 'get') throw new Error(`unexpected GET ${path}`);
      const kind = api.toLowerCase();
      if (!uuid) return { [kind]: form(kind, {}) };
      return items.has(uuid) ? { [kind]: form(kind, items.get(uuid)!.data) } : [];
    },
    post: async (path: string, body?: any): Promise<any> => {
      posts.push(path);
      if (path === '/haproxy/service/reconfigure') return { status: applies ? 'ok' : 'failed' };
      const [, verb, api, uuid] = /^\/haproxy\/settings\/(add|set|del)([A-Z][a-z]+)(?:\/(.+))?$/.exec(path) ?? [];
      const kind = api?.toLowerCase();
      if (verb === 'add') return set(kind, uuidOf(next++), body[kind]);
      if (verb === 'set') return set(kind, uuid, body[kind]);
      if (verb !== 'del') throw new Error(`unexpected POST ${path}`);
      for (const [, i] of items) for (const v of Object.values(i.data)) if (v.split(',').includes(uuid)) throw new Error('Item in use');
      return { result: items.delete(uuid) ? 'deleted' : 'not found' };
    },
  };
  return {
    client: client as any, unknown, posts,
    add: (kind: string, data: Record<string, string>) => { const id = uuidOf(next++); items.set(id, { kind, data }); return id; },
    data: (uuid: string) => items.get(uuid)?.data,
    count: (kind: string) => [...items.values()].filter(i => i.kind === kind).length,
    failApply: () => { applies = false; },
  };
}
