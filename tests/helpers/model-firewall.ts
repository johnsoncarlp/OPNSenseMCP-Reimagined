// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// A stand-in for OPNsense's configuration API, built from OPNsense's own
// models (tests/fixtures/opnsense-models.json, made by
// scripts/extract-opnsense-models.py) instead of from what we think it
// accepts. It stores items as OPNsense does: a field the model does not have
// is ignored and the answer is still "saved" (here it is recorded in
// `unknown`), an invalid value is refused, and set creates an item for a uuid
// it does not know.
import fs from 'fs';
import type { ApiReplies } from './feature-harness.js';

interface Field { type: string; required?: boolean; default?: string; multiple?: boolean; min?: number; max?: number; mask?: string; ranges?: boolean; case?: string; options?: string[] }
interface Model { path: string; fields: Record<string, Field> }
type Item = Record<string, string>;

const MODELS: Record<string, Record<string, Model>> = JSON.parse(fs.readFileSync('tests/fixtures/opnsense-models.json', 'utf8'));
export const RELEASES = Object.keys(MODELS);

const INTERFACES = ['wan', 'lan', 'opt1', 'lo0'];
// Values that come from the firewall, not from the model.
const LISTS: Record<string, string[]> = {
  InterfaceField: INTERFACES,
  VlanInterfaceField: ['vtnet0', 'vtnet1'],
  ProtocolField: ['any', 'ICMP', 'IGMP', 'GGP', 'IPENCAP', 'TCP', 'UDP', 'TCP/UDP', 'GRE', 'ESP', 'AH', 'IPV6-ICMP', 'OSPF', 'CARP', 'PFSYNC', 'SCTP'],
  ConfigdActionsField: [],
};
// What /<module>/<controller>/get calls the model.
const ROOTS: Record<string, string> = {
  'unbound/settings': 'unbound', 'monit/settings': 'monit', 'acmeclient/settings': 'acmeclient', 'haproxy/settings': 'haproxy',
  'interfaces/vlansettings': 'vlan', 'firewall/filter': 'filter', 'firewall/sourcenat': 'filter', 'firewall/alias': 'alias', 'kea/dhcpv4': 'dhcpv4',
};

const nest = (flat: Record<string, unknown>) => {
  const out: any = {};
  for (const [path, value] of Object.entries(flat)) {
    const steps = path.split('.');
    let at = out;
    for (const step of steps.slice(0, -1)) at = at[step] ??= {};
    at[steps[steps.length - 1]] = value;
  }
  return out;
};
const flatten = (body: any, prefix = ''): [string, unknown][] => Object.entries(body ?? {}).flatMap(([key, value]) =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? flatten(value, `${prefix}${key}.`) : [[prefix + key, value] as [string, unknown]]);

export function modelFirewall(release: string, replies: ApiReplies = {}) {
  const models = MODELS[release];
  const items = new Map<string, { model: string; data: Item }>();
  const unknown: string[] = [];
  const refused: string[] = [];
  let next = 1;
  const newId = () => `00000000-0000-4000-8000-${String(next++).padStart(12, '0')}`;

  const choices = (field: Field) => field.options ?? (field.case === 'lower' ? LISTS[field.type]?.map(v => v.toLowerCase()) : LISTS[field.type]);
  const problem = (field: Field, value: string): string | null => {
    // OPNsense fills in numbers and ids itself.
    if (value === '') return field.required && !/Sequence|AutoNumber|UniqueId/.test(field.type) ? 'A value is required.' : null;
    const parts = field.multiple ? value.split(',') : [value];
    const list = choices(field);
    if (list?.length && parts.some(p => !list.includes(p))) return `"${value}" is not in list ${list.join(' ').slice(0, 200)}`;
    if (field.type === 'BooleanField' && !/^[01]$/.test(value)) return `"${value}" is not 0 or 1`;
    if (field.type === 'IntegerField' && (!/^-?\d+$/.test(value) || Number(value) < (field.min ?? -Infinity) || Number(value) > (field.max ?? Infinity))) return `"${value}" is no integer from ${field.min} to ${field.max}`;
    if (field.type === 'PortField' && !(/^\d+$/.test(value) || (field.ranges && /^\d+-\d+$/.test(value)) || /^[a-z_]+$/i.test(value))) return `"${value}" is no port`;
    if (field.type === 'ModelRelationField' && parts.some(p => !items.has(p))) return `related item ${value} not found`;
    if (field.mask) {
      const [, source, flags] = /^\/(.*)\/([a-z]*)$/s.exec(field.mask) ?? [];
      if (source !== undefined && !new RegExp(source.replace(/^\\A/, '^').replace(/\\z$/, '$'), flags.replace(/[^imsu]/g, '')).test(value)) return `"${value}" does not match ${field.mask}`;
    }
    return null;
  };

  const store = (key: string, id: string, body: any, postField: string) => {
    const { fields } = models[key];
    const data = { ...(items.get(id)?.data ?? Object.fromEntries(Object.entries(fields).map(([k, f]) => [k, f.default ?? '']))) };
    const validations: Record<string, string> = {};
    for (const [name, value] of flatten(body)) {
      const field = fields[name];
      // An edit form's {option: {value, selected}} posted back makes OPNsense throw.
      if (!field) {
        const parent = Object.keys(fields).find(f => name.startsWith(`${f}.`));
        if (parent) throw new Error(`Invalid input type for ${parent}: expected a single value`);
        unknown.push(`${key}: ${name}`);
        continue;
      }
      if (Array.isArray(value)) throw new Error(`Invalid input type for ${name}: expected a single value`);
      data[name] = String(value ?? '');
    }
    for (const [name, field] of Object.entries(fields)) {
      const wrong = problem(field, data[name]);
      if (wrong) validations[`${postField}.${name}`] = wrong;
    }
    if (Object.keys(validations).length) {
      refused.push(`${key}: ${JSON.stringify(validations)}`);
      return { result: 'failed', validations };
    }
    items.set(id, { model: key, data });
    return { result: 'saved', uuid: id };
  };

  // An edit form lists the choices, with the chosen ones selected.
  const form = (key: string, data: Item) => nest(Object.fromEntries(Object.entries(models[key].fields).map(([name, field]) => {
    const list = field.type === 'ModelRelationField' || name === 'categories' ? [...items.keys()] : choices(field);
    const chosen = (data[name] ?? '').split(',');
    return [name, list ? Object.fromEntries(list.map(o => [o, { value: items.get(o)?.data.name ?? o, selected: chosen.includes(o) ? 1 : 0 }])) : data[name] ?? ''];
  })));
  const of = (key: string) => [...items].filter(([, i]) => i.model === key);

  const plain = (s = '') => s.replace(/_/g, '').toLowerCase();
  const answer = (method: string, url: string): ((body: any) => unknown) | undefined => {
    const [module, controller, action = '', ...params] = url.split('?')[0].replace(/^\//, '').split('/');
    const base = `${plain(module)}/${plain(controller)}`;
    const [, verb, rest] = /^(add|set|del|get|search|toggle)(.*)$/.exec(plain(action)) ?? [];
    const id = params[0] ? decodeURIComponent(params[0]) : undefined;
    const key = [`${base}/${rest}`, `${base}/${rest?.replace(/s$/, '')}`].find(k => models[k]);
    if (plain(action) === 'get' && !id && !(models[`${base}/`] && !ROOTS[base])) {
      const root = ROOTS[base];
      const parts = Object.entries(models).filter(([k]) => k.startsWith(root === 'acmeclient' ? 'acmeclient/' : `${base}/`));
      if (root && parts.length) return () => ({ [root]: nest(Object.fromEntries(parts.map(([k, m]) => [m.path, Object.fromEntries(of(k).map(([i, x]) => [i, form(k, x.data)]))]))) });
    }
    if (base === 'acmeclient/settings' && plain(action) === 'set') return body => {
      for (const [uuid, change] of Object.entries(body.acmeclient?.certificates?.certificate ?? body.certificates?.certificate ?? {})) {
        const r = store('acmeclient/settings/certificate', uuid, change, 'certificate');
        if (r.result !== 'saved') return r;
      }
      return { result: 'saved' };
    };
    if (/^(reconfigure|apply|dnsbl)$/.test(plain(action)) && method === 'POST') return () => ({ status: 'ok', result: 'OK' });
    if (plain(action) === 'getaliasuuid') return () => { const hit = of('firewall/alias/item').find(([, i]) => i.data.name === id); return hit ? { uuid: hit[0] } : []; };
    if (!key) return undefined;
    if (method === 'POST' && verb === 'add') return body => { const [[name, data]] = Object.entries(body); return store(key, newId(), key.includes('vlan') ? { ...(data as object), vlanif: 'vlan01' } : data, name); };
    if (method === 'POST' && verb === 'set' && !id) return body => { const [[name, data]] = Object.entries(body); return store(key, newId(), data, name); };
    if (method === 'POST' && verb === 'set') return body => { const [[name, data]] = Object.entries(body); const { uuid: _, ...r } = store(key, id!, data, name) as any; return r; };
    if (method === 'POST' && verb === 'del') return () => ({ result: items.delete(id!) ? 'deleted' : 'not found' });
    if (method === 'POST' && verb === 'toggle') return () => { const i = items.get(id!)!; i.data.enabled = params[1] ?? (i.data.enabled === '1' ? '0' : '1'); return { result: 'Enabled', changed: true }; };
    if (method === 'GET' && verb === 'search') return () => { const rows = of(key).map(([uuid, i]) => ({ ...i.data, uuid, ...(key.includes('assignment') ? { identifier: uuid } : {}) })); return { rows, total: rows.length, rowCount: rows.length }; };
    if (method === 'GET' && verb === 'get') return () => {
      if (id && items.has(id) && key.includes('assignment')) return { interface: { ...form(key, items.get(id)!.data), identifier: id } };
      if (id && !items.has(id)) return { [lastStep(key)]: form(key, {}) };
      return { [lastStep(key)]: form(key, id ? items.get(id)!.data : Object.fromEntries(Object.entries(models[key].fields).map(([k, f]) => [k, f.default ?? '']))) };
    };
    return undefined;
  };
  // The name of an item in requests and answers: host, blocklist, rule, alias, ...
  const lastStep = (key: string) => key === 'routing/groupsettings/' ? 'gateway_group' : key.startsWith('interfaces/assignment') ? 'interface' : models[key].path.split('.').pop()!;

  const api = new Proxy({} as ApiReplies, {
    get: (_, request) => {
      const [method, url] = String(request).split(' ');
      return replies[String(request)] ?? replies[`${method} ${url.split('?')[0]}`] ?? answer(method, url);
    },
  });
  return {
    api, unknown, refused,
    has: (key: string) => key in models,
    /** An item that is already there; its fields are checked too. */
    add: (key: string, data: Item, id = newId()): string => {
      const before = unknown.length;
      const r = store(key, id, data, 'seed') as any;
      if (r.result !== 'saved' || unknown.length > before) throw new Error(`test data for ${key}: ${JSON.stringify(r)} ${unknown.slice(before)}`);
      return id;
    },
    data: (id: string) => items.get(id)?.data,
    all: (key: string) => of(key).map(([id, i]): Item => ({ uuid: id, ...i.data })),
  };
}
