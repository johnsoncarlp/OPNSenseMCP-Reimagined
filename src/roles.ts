// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson
// Copyright (c) 2026 Mathias Rangger

/**
 * Roles (#155): which tools a client of this server may use, as
 * `<feature>:<level>` permissions. OPNSENSE_ROLE picks one or more, built in or
 * from OPNSENSE_ROLES_FILE. They are read once at startup, and no tool can
 * change them. Without a role nothing is restricted.
 *
 * A role limits this server, not the API key: whoever can read the key can
 * call the firewall directly.
 */
import fs from 'node:fs';
import { OPNSenseAPIClient } from './api/client.js';
import type { ToolLevel } from './features/define.js';

const LEVELS: readonly ToolLevel[] = ['read', 'operate', 'change', 'admin'];

const area = (...features: string[]): string[] =>
  features.flatMap(f => (['read', 'operate', 'change'] as const).map(level => `${f}:${level}`));

export const BUILT_IN_ROLES: Readonly<Record<string, readonly string[]>> = {
  viewer: ['*:read'],
  operator: ['*:read', '*:operate'],
  'firewall-admin': area('firewall-rules', 'firewall-aliases', 'firewall-log', 'nat'),
  'dns-admin': area('dns'),
  admin: ['*:*'],
};

/** The features each API controller belongs to, for calls that no tool stands for: macro steps, and the API client's own check. */
const CONTROLLERS: Readonly<Record<string, { features: readonly string[]; operate?: readonly string[]; admin?: true }>> = {
  'acmeclient/actions': { features: ['acme'] },
  'acmeclient/certificates': { features: ['acme'], operate: ['sign'] },
  'acmeclient/service': { features: ['acme'], operate: ['reconfigure'] },
  'acmeclient/settings': { features: ['acme'] },
  'core/backup': { features: ['backups'], admin: true },
  'core/firmware': { features: ['firmware'], admin: true },
  'core/service': { features: ['system'], operate: ['start', 'stop', 'restart'] },
  'core/snapshots': { features: ['firmware'] },
  'core/system': { features: ['system'] },
  'crowdsec/alerts': { features: ['crowdsec'] },
  'crowdsec/bouncers': { features: ['crowdsec'] },
  'crowdsec/decisions': { features: ['crowdsec'] },
  'crowdsec/machines': { features: ['crowdsec'] },
  'crowdsec/service': { features: ['crowdsec'], operate: ['reconfigure'] },
  'crowdsec/version': { features: ['crowdsec'] },
  'diagnostics/activity': { features: ['system'] },
  'diagnostics/dns': { features: ['dns'] },
  'diagnostics/firewall': { features: ['firewall-log'], operate: ['killstates', 'delstate'] },
  'diagnostics/interface': { features: ['devices', 'interfaces', 'routing'], operate: ['delroute'] },
  'diagnostics/log': { features: ['logs'] },
  'diagnostics/packetcapture': { features: ['packet-capture'], operate: ['set', 'start', 'stop', 'remove'] },
  'diagnostics/ping': { features: ['diagnostics'], operate: ['set', 'start', 'stop', 'remove'] },
  'diagnostics/portprobe': { features: ['diagnostics'], operate: ['set'] },
  'diagnostics/system': { features: ['system'] },
  'diagnostics/systemhealth': { features: ['system'] },
  'diagnostics/traceroute': { features: ['diagnostics'], operate: ['set'] },
  'diagnostics/traffic': { features: ['interfaces', 'diagnostics'] },
  'dnsmasq/leases': { features: ['dhcp', 'devices'] },
  'firewall/alias': { features: ['firewall-aliases'], operate: ['reconfigure'] },
  'firewall/aliasutil': { features: ['firewall-aliases'], operate: ['add', 'delete', 'flush'] },
  'firewall/category': { features: ['firewall-rules'] },
  'firewall/dnat': { features: ['nat'], operate: ['apply'] },
  'firewall/filter': { features: ['firewall-rules'], operate: ['togglerule', 'apply'] },
  'firewall/filterutil': { features: ['firewall-rules'] },
  'firewall/group': { features: ['interfaces'] },
  'firewall/npt': { features: ['nat'], operate: ['apply'] },
  'firewall/onetoone': { features: ['nat'], operate: ['apply'] },
  'firewall/sourcenat': { features: ['nat'], operate: ['apply'] },
  'haproxy/service': { features: ['haproxy'], operate: ['start', 'stop', 'restart', 'reload', 'reconfigure'] },
  'haproxy/settings': { features: ['haproxy'] },
  'haproxy/statistics': { features: ['haproxy'] },
  'hostdiscovery/service': { features: ['devices'] },
  'interfaces/assignment': { features: ['interfaces'], operate: ['reconfigure'] },
  'interfaces/overview': { features: ['interfaces'], operate: ['reloadinterface'] },
  'interfaces/vlansettings': { features: ['vlans'], operate: ['reconfigure'] },
  'ipsec/sessions': { features: ['vpn'] },
  'kea/dhcpv4': { features: ['dhcp'] },
  'kea/leases4': { features: ['dhcp', 'devices'] },
  'kea/service': { features: ['dhcp'], operate: ['reconfigure'] },
  'monit/service': { features: ['monit'], operate: ['reconfigure'] },
  'monit/settings': { features: ['monit'] },
  'monit/status': { features: ['monit'] },
  'openvpn/service': { features: ['vpn'] },
  'routes/gateway': { features: ['routing', 'diagnostics'] },
  'routing/groupsettings': { features: ['routing'], operate: ['reconfigure'] },
  'routing/settings': { features: ['routing'], operate: ['reconfigure'] },
  'trust/cert': { features: ['haproxy'] },
  'unbound/diagnostics': { features: ['dns'] },
  'unbound/overview': { features: ['dns'] },
  'unbound/service': { features: ['dns'], operate: ['reconfigure', 'dnsbl'] },
  'unbound/settings': { features: ['dns'] },
  'wireguard/client': { features: ['diagnostics'] },
  'wireguard/general': { features: ['diagnostics'] },
  'wireguard/server': { features: ['diagnostics'] },
  'wireguard/service': { features: ['diagnostics'] },
};

/** `/api/firewall/d_nat/addRule/x` -> controller `firewall/dnat`, action `addrule`: OPNsense accepts either spelling. */
function route(path: string): { controller: string; action: string } {
  const [module = '', controller = '', action = ''] = path.split('?')[0].split('/').filter(Boolean)
    .filter((s, i) => i > 0 || s !== 'api').map(s => s.replace(/_/g, '').toLowerCase());
  return { controller: `${module}/${controller}`, action };
}

/** What the active role permits. */
export class Access {
  private readonly granted: ReadonlySet<string>;

  constructor(readonly role: string, permissions: Iterable<string>) {
    this.granted = new Set(permissions);
  }

  permits(feature: string, level: ToolLevel): boolean {
    return [`${feature}:${level}`, `${feature}:*`, `*:${level}`, '*:*'].some(p => this.granted.has(p));
  }

  /** Whether the role permits anything besides looking. */
  get changesAnything(): boolean {
    return [...this.granted].some(p => !p.endsWith(':read'));
  }

  /** Why `what` is refused, or null when the role permits it. */
  refusal(what: string, feature: string, level: ToolLevel): string | null {
    return this.permits(feature, level) ? null : this.explain(what, `${feature}:${level}`);
  }

  /**
   * The same for one API request that no tool stands for: a macro step. A
   * path this server's tools do not use needs `admin`.
   */
  requestRefusal(method: string, path: string): string | null {
    const { controller, action } = route(path);
    const known = CONTROLLERS[controller];
    const what = `${method} ${path}`;
    if (!known) return this.permits('*', 'admin') ? null : this.explain(what, '*:admin');
    const level: ToolLevel = known.admin ? 'admin'
      : known.operate?.includes(action) ? 'operate'
        : method === 'GET' || (method === 'POST' && (OPNSenseAPIClient.isPostRead(path) || OPNSenseAPIClient.isRecordedSearchPost(path))) ? 'read' : 'change';
    return known.features.some(f => this.permits(f, level)) ? null
      : this.explain(what, known.features.map(f => `${f}:${level}`).join(' or '));
  }

  /**
   * The API client's check on every request that changes something, behind the
   * check on the tool: a tool's mistake cannot reach an area the role may
   * not touch at all. It cannot tell `operate` from `change`, because
   * toggling a rule and editing it are the same request.
   */
  writeRefusal(method: string, path: string): string | null {
    const features = CONTROLLERS[route(path).controller]?.features ?? ['*'];
    const levels: readonly ToolLevel[] = features[0] === '*' ? ['admin'] : ['operate', 'change', 'admin'];
    return features.some(f => levels.some(l => this.permits(f, l))) ? null
      : this.explain(`${method} ${path}`, features.map(f => `${f}:${levels.length > 1 ? 'change' : 'admin'}`).join(' or '));
  }

  private explain(what: string, permission: string): string {
    return `${what} is not permitted: it needs ${permission}, and the active role is ${this.role}. ` +
      'Whoever runs this server sets the role (OPNSENSE_ROLE); it cannot be changed from here.';
  }
}

/** The permissions in a role's `allow`, checked: a typo must not quietly grant less or more. */
function checkedPermissions(role: string, definition: unknown, features: readonly string[]): string[] {
  const allow = (definition as { allow?: unknown } | null)?.allow;
  const extra = Object.keys(definition ?? {}).filter(k => k !== 'allow');
  if (!Array.isArray(allow) || !allow.length || extra.length) {
    throw new Error(`role "${role}" must be { "allow": ["<feature>:<level>", ...] }`);
  }
  for (const p of allow) {
    const [feature, level, ...rest] = String(p).split(':');
    if (rest.length || (feature !== '*' && !features.includes(feature)) || (level !== '*' && !LEVELS.includes(level as ToolLevel))) {
      throw new Error(`role "${role}": "${p}" is not a permission. Use <feature>:<level>, or * for either. ` +
        `Features: ${features.join(', ')}. Levels: ${LEVELS.join(', ')}`);
    }
  }
  return allow as string[];
}

/** The roles in OPNSENSE_ROLES_FILE: { "<name>": { "allow": [...] } }. */
function customRoles(file: string, features: readonly string[]): Record<string, readonly string[]> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    throw new Error(`cannot read the role file ${file}: ${(e as Error).message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error(`the role file ${file} must hold one JSON object`);
  return Object.fromEntries(Object.entries(parsed).map(([name, definition]) => {
    if (!/^[a-z0-9][a-z0-9_-]*$/i.test(name)) throw new Error(`"${name}" is not a role name: use letters, digits, "-" and "_"`);
    if (Object.hasOwn(BUILT_IN_ROLES, name)) throw new Error(`role "${name}" is built in and cannot be redefined`);
    return [name, checkedPermissions(name, definition, features)];
  }));
}

/**
 * The access OPNSENSE_ROLE gives, or null when it is not set. Throws on an
 * unknown role or a bad role file, and on a variable that is set but empty:
 * the server must not start with more access than was meant.
 */
export function loadAccess(env: NodeJS.ProcessEnv, features: readonly string[]): Access | null {
  if (env.OPNSENSE_ROLE === undefined) return null;
  const names = env.OPNSENSE_ROLE.split(',').map(n => n.trim()).filter(Boolean);
  if (!names.length) throw new Error('OPNSENSE_ROLE is set but empty. Name a role, or remove the variable');
  const roles = { ...BUILT_IN_ROLES, ...(env.OPNSENSE_ROLES_FILE ? customRoles(env.OPNSENSE_ROLES_FILE, features) : {}) };
  for (const n of names) {
    if (!Object.hasOwn(roles, n)) throw new Error(`OPNSENSE_ROLE: there is no role "${n}". Roles: ${Object.keys(roles).join(', ')}`);
  }
  return new Access(names.join(', '), names.flatMap(n => roles[n]));
}
