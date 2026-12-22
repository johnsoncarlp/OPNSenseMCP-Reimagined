#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson
/**
 * Creates an OPNsense API user for the MCP server with only the privileges
 * the chosen features need, and prints its API key once.
 *
 *   node scripts/create-api-user.mjs --name mcp --features firewall-rules,dns [--read-only]
 *   node scripts/create-api-user.mjs --name dns-team --role dns-admin
 *   node scripts/create-api-user.mjs --name dns-team --role dns-admin --update
 *   node scripts/create-api-user.mjs --list
 *
 * Run by a person, with an administrator's API key in the environment
 * (OPNSENSE_ADMIN_KEY, OPNSENSE_ADMIN_SECRET). Deliberately not an MCP tool:
 * an agent must not be able to create credentials. One file without
 * dependencies, so it can be downloaded and run on its own.
 *
 * FEATURES and PRIVILEGES below are also the source of the tables in
 * docs/PERMISSIONS.md (npm run docs:tools).
 */
/* global Buffer, URL, console, process */
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

/** Needed whatever the features: lets the server read the OPNsense version (25.7 and later). */
export const BASE = ['page-system-login-logout'];
/** "Deny config write". */
export const READ_ONLY = 'user-config-readonly';

/**
 * @type {Record<string, { read: string[], write: string[], note?: string }>}
 * Feature (src/features/) -> privilege IDs. `write` is what its write tools
 * need on top of `read`; mostly nothing, because an OPNsense privilege covers
 * a page, both reading and changing it.
 */
export const FEATURES = {
  system: { read: ['page-system-status', 'page-diagnostics-system-activity', 'page-diagnostics-health', 'page-status-services'], write: [], note: '"Status: Services" is only needed for `list_services`' },
  'firewall-rules': { read: ['page-filter-api', 'page-firewall-categories', 'page-firewall-rules'], write: [], note: '"Firewall: Categories" is only needed for the category tools. "Firewall: Rules [legacy]" adds the rule counters only. 26.7 has it only with the `os-firewall-legacy` plugin' },
  'firewall-aliases': { read: ['page-firewall-aliases', 'page-diagnostics-tables'], write: ['page-firewall-alias-edit'] },
  'firewall-log': { read: ['page-diagnostics-logs-firewall-dynamic', 'page-diagnostics-showstates'], write: [] },
  logs: {
    read: ['page-diagnostics-logs-system', 'page-diagnostics-logs-gateways', 'page-status-systemlogs-routing', 'page-diagnostics-logs-firewall-general', 'page-diagnostics-logs-resolver', 'page-diagnostics-logs-dnsmasq', 'page-diagnostics-logs-kea', 'page-diagnostics-logs-dhcp', 'page-status-systemlogs-ntpd', 'page-wireguard-logs', 'page-status-systemlogs-openvpn', 'page-status-systemlogs-ipsecvpn', 'page-status-systemlogs-ppp', 'page-status-systemlogs-portalauth'], write: [],
    note: 'Leave out the logs you do not need. `audit` and `boot` need "All pages" before 26.7, `wireguard` on 25.1. The logs of updates and intrusion detection come with the privilege of that service, from 26.7 on also those of Monit, DHCRelay and Hostwatch (its own log privilege); before that these three need "All pages"',
  },
  nat: {
    read: ['page-filter-snat-api', 'page-firewall-nat-portforward-edit', 'page-firewall-nat-1-1-edit', 'page-firewall-nat-npt', 'page-diagnostics-configurationhistory'], write: [],
    note: 'Configuration History is for reading rules the NAT API does not list. Changing port forwards and outbound rules before 26.1 also needs SSH',
  },
  dhcp: { read: ['page-dhcp-kea-v4', 'page-services-dnsforwarder', 'page-status-dhcpleases'], write: [], note: 'Only the privilege of the DHCP server you run is needed: Kea, Dnsmasq or ISC' },
  dns: { read: ['page-services-unbound', 'page-status-dnsoverview', 'page-diagnostics-networkinsight'], write: [] },
  routing: { read: ['page-system-gateways', 'page-system-gatewaygroups', 'page-diagnostics-routingtables'], write: [], note: '`delete_route` needs "All pages"' },
  interfaces: { read: ['page-status-interfaces', 'page-interfaces-assignnetworkports', 'page-interfaces-groups-edit', 'page-interfaces-vlan-edit', 'page-diagnostics-netstat', 'page-status-trafficgraph'], write: [] },
  vlans: { read: ['page-interfaces-vlan-edit'], write: [] },
  devices: { read: ['page-diagnostics-arptable', 'page-interfaces-vlan-edit', 'page-dhcp-kea-v4', 'page-services-dnsforwarder', 'page-status-dhcpleases', 'page-hostdiscovery'], write: [], note: 'As for `dhcp`, only the privilege of the DHCP server you run is needed. "Interfaces: Hostwatch" exists from 25.7.11 on' },
  diagnostics: { read: ['page-diagnostics-ping', 'page-diagnostics-traceroute', 'page-system-gateways', 'page-wireguard-config', 'page-diagnostics-testport', 'page-status-trafficgraph'], write: [] },
  vpn: { read: ['page-status-openvpn', 'page-status-ipsec'], write: [] },
  'packet-capture': { read: ['page-diagnostics-packetcapture', 'page-status-interfaces'], write: [], note: 'A user with "Deny config write" cannot start a capture' },
  firmware: { read: ['page-system-firmware-manualupdate', 'page-snapshots'], write: [] },
  backups: { read: ['page-diagnostics-configurationhistory'], write: [] },
  monit: { read: ['page-services-monit'], write: [], note: 'From 26.1.11 on, changing Monit needs "All pages"' },
  haproxy: { read: ['page-services-haproxy', 'page-system-certmanager'], write: [] },
  acme: { read: ['page-services-acmeclient'], write: [] },
  iac: { read: ['page-interfaces-vlan-edit', 'page-filter-api'], write: [] },
};

/**
 * Features that need no privileges of their own, and why.
 * @type {Record<string, string>}
 */
export const NO_PRIVILEGES = {
  server: 'Only the ones every user gets',
  macro: 'A macro needs those of the calls it plays',
  ssh: 'Uses the SSH account (`OPNSENSE_SSH_*`), not the API user',
};

/**
 * Privilege ID -> its name in the GUI (26.7), its name in older releases where
 * that differs, and what else it allows that one may not expect.
 * @type {Record<string, { name: string, older?: string, gives?: string }>}
 */
export const PRIVILEGES = {
  'page-system-login-logout': { name: 'Lobby: Dashboard' },
  [READ_ONLY]: { name: 'System: Deny config write' },
  'page-filter-api': { name: 'Firewall: Rules', older: '26.1: Firewall: Rules [new]; 25.x: Firewall: Automation: Filter' },
  'page-firewall-rules': { name: 'Firewall: Rules [legacy]', older: 'before 26.7: Firewall: Rules' },
  'page-firewall-categories': { name: 'Firewall: Categories' },
  'page-firewall-aliases': { name: 'Firewall: Aliases' },
  'page-firewall-alias-edit': { name: 'Firewall: Alias: Edit' },
  'page-diagnostics-tables': { name: 'Diagnostics: PF Table IP addresses' },
  'page-diagnostics-logs-firewall-dynamic': { name: 'Diagnostics: Logs: Firewall: Live View' },
  'page-diagnostics-showstates': { name: 'Diagnostics: Show States', gives: 'dropping firewall states, even with "Deny config write"' },
  'page-diagnostics-logs-system': { name: 'Diagnostics: Logs: System', gives: 'clearing the logs' },
  'page-diagnostics-logs-gateways': { name: 'Diagnostics: Logs: Gateways', gives: 'clearing the log' },
  'page-status-systemlogs-routing': { name: 'Status: System logs: Routing', gives: 'clearing the log' },
  'page-diagnostics-logs-firewall-general': { name: 'Diagnostics: Log: Firewall: General', gives: 'clearing the log' },
  'page-diagnostics-logs-resolver': { name: 'Services: Unbound DNS: Log File', gives: 'clearing the log' },
  'page-diagnostics-logs-dnsmasq': { name: 'Services: Dnsmasq DNS/DHCP: Log File', gives: 'clearing the log' },
  'page-diagnostics-logs-kea': { name: 'Services: DHCP: Kea Log File', gives: 'clearing the log' },
  'page-diagnostics-logs-dhcp': { name: 'Diagnostics: Logs: DHCP', older: '25.x only: ISC DHCP', gives: 'clearing the log' },
  'page-status-systemlogs-ntpd': { name: 'Status: System logs: NTP', gives: 'clearing the log' },
  'page-wireguard-logs': { name: 'VPN: WireGuard: Log', gives: 'clearing the log' },
  'page-status-systemlogs-openvpn': { name: 'Status: System logs: OpenVPN', gives: 'clearing the log' },
  'page-status-systemlogs-ipsecvpn': { name: 'Status: System logs: IPsec VPN', gives: 'clearing the log' },
  'page-status-systemlogs-ppp': { name: 'Status: System logs: PPP', gives: 'clearing the log' },
  'page-status-systemlogs-portalauth': { name: 'Status: System logs: Captive portal', gives: 'clearing the log' },
  'page-filter-snat-api': { name: 'Firewall: NAT: Source NAT', older: '25.x: Firewall: Automation: Source NAT' },
  'page-firewall-nat-portforward-edit': { name: 'Firewall: NAT: Destination NAT', older: '25.x: Firewall: NAT: Port Forward: Edit' },
  'page-firewall-nat-1-1-edit': { name: 'Firewall: NAT: 1:1' },
  'page-firewall-nat-npt': { name: 'Firewall: NAT: NPTv6' },
  'page-diagnostics-configurationhistory': { name: 'Diagnostics: Configuration History', gives: 'downloading the whole configuration, with its password hashes and keys, and reverting to an older one' },
  'page-dhcp-kea-v4': { name: 'Services: DHCP: Kea(v4)' },
  'page-services-dnsforwarder': { name: 'Services: Dnsmasq DNS/DHCP: Settings' },
  'page-status-dhcpleases': { name: 'Services: ISC DHCPv4: Leases', older: '25.x: Status: DHCP leases' },
  'page-services-unbound': { name: 'Services: Unbound', older: '25.x: Services: Unbound (MVC)' },
  'page-system-gateways': { name: 'System: Gateways' },
  'page-system-gatewaygroups': { name: 'System: Gateway Groups' },
  'page-diagnostics-routingtables': { name: 'Diagnostics: Routing tables' },
  'page-status-interfaces': { name: 'Status: Interfaces' },
  'page-interfaces-assignnetworkports': { name: 'Interfaces: Assign network ports' },
  'page-interfaces-groups-edit': { name: 'Firewall: Groups', older: '25.1: Interfaces: Groups: Edit' },
  'page-interfaces-vlan-edit': { name: 'Interfaces: VLAN' },
  'page-diagnostics-arptable': { name: 'Diagnostics: ARP Table' },
  'page-diagnostics-ping': { name: 'Diagnostics: Ping' },
  'page-diagnostics-traceroute': { name: 'Diagnostics: Traceroute' },
  'page-wireguard-config': { name: 'VPN: WireGuard: Configuration', older: '25.1: VPN: WireGuard', gives: 'reading WireGuard private keys' },
  'page-diagnostics-packetcapture': { name: 'Diagnostics: Packet Capture', gives: 'recording network traffic' },
  'page-system-firmware-manualupdate': { name: 'System: Firmware', gives: 'updating the firewall, installing plugins and rebooting, even with "Deny config write"' },
  'page-system-status': { name: 'System: Status', gives: 'dismissing alerts' },
  'page-diagnostics-system-activity': { name: 'Diagnostics: System Activity' },
  'page-diagnostics-health': { name: 'Diagnostics: System Health', gives: 'deleting the recorded history' },
  'page-status-services': { name: 'Status: Services', gives: 'starting, stopping and restarting any service, even with "Deny config write"' },
  'page-status-dnsoverview': { name: 'Status: DNS Overview', gives: 'deleting the recorded queries' },
  'page-diagnostics-networkinsight': { name: 'Diagnostics: Network Insight', gives: 'reading the recorded traffic flows' },
  'page-diagnostics-netstat': { name: 'Diagnostics: Netstat' },
  'page-status-trafficgraph': { name: 'Reporting: Traffic' },
  'page-hostdiscovery': { name: 'Interfaces: Hostwatch', older: 'before 26.7: Interfaces: Neighbors: Automatic discovery', gives: 'changing its settings' },
  'page-diagnostics-testport': { name: 'Diagnostics: Test Port' },
  'page-status-openvpn': { name: 'Status: OpenVPN', gives: 'disconnecting users and restarting OpenVPN, even with "Deny config write"' },
  'page-status-ipsec': { name: 'Status: IPsec', gives: 'connecting and disconnecting tunnels, even with "Deny config write"' },
  'page-snapshots': { name: 'System: Snapshots', gives: 'creating, activating and deleting snapshots, even with "Deny config write"' },
  'page-services-monit': { name: 'Services: Monit', older: 'before 26.7: WebCfg - Services: Monit System Monitoring page', gives: 'running any program as root, through Monit checks (before 26.1.11)' },
  'page-services-haproxy': { name: 'Services: HAProxy' },
  'page-system-certmanager': { name: 'System: Trust: Certificates', older: 'before 26.7: System: Certificate Manager', gives: 'reading certificate private keys' },
  'page-services-acmeclient': { name: 'Services: ACME Client', gives: 'reading ACME account keys and DNS provider credentials' },
};

/** Lets the holder download the whole configuration, so a role gets it only on request. */
export const CONFIG_HISTORY = 'page-diagnostics-configurationhistory';

/**
 * The server's built-in roles (src/roles.ts), by feature: a user for a role
 * can do on the firewall about what the role can do in the server. `write`:
 * also the privileges only changes need. `readOnly`: "Deny config write".
 * @type {Record<string, { features: string[], write?: boolean, readOnly?: boolean, configHistory?: boolean }>}
 */
export const ROLES = {
  viewer: { features: Object.keys(FEATURES), readOnly: true },
  operator: { features: Object.keys(FEATURES) },
  'firewall-admin': { features: ['firewall-rules', 'firewall-aliases', 'firewall-log', 'nat'], write: true },
  'dns-admin': { features: ['dns'], write: true },
  admin: { features: Object.keys(FEATURES), write: true, configHistory: true },
};

/** The privilege IDs for one or more roles: the sum, so read-only only when every role is. */
export function privilegesForRoles(names, { configHistory = false } = {}) {
  for (const n of names) if (!Object.hasOwn(ROLES, n)) throw new Error(`Unknown role "${n}". Roles: ${Object.keys(ROLES).join(', ')}`);
  const roles = names.map(n => ROLES[n]);
  const readOnly = roles.every(r => r.readOnly);
  const ids = roles.flatMap(r => privilegesFor(r.features, { readOnly: !r.write }).filter(id => id !== READ_ONLY));
  if (readOnly) ids.push(READ_ONLY);
  const keep = configHistory || roles.some(r => r.configHistory);
  return { readOnly, privileges: [...new Set(ids)].filter(id => keep || id !== CONFIG_HISTORY) };
}

/** The privilege IDs for `features`, without duplicates. */
export function privilegesFor(features, { readOnly = false } = {}) {
  const ids = [...BASE];
  for (const f of features) {
    if (!Object.hasOwn(FEATURES, f)) throw new Error(`Unknown feature "${f}". Features: ${Object.keys(FEATURES).join(', ')}`);
    ids.push(...FEATURES[f].read, ...(readOnly ? [] : FEATURES[f].write));
  }
  if (readOnly) ids.push(READ_ONLY);
  return [...new Set(ids)];
}

/** Minimal API client: JSON in and out, errors for anything but a 2xx. */
export function apiClient({ host, key, secret, ca, insecure }) {
  const base = new URL(/^https?:\/\//i.test(host) ? host : `https://${host}`);
  if (base.protocol !== 'https:') throw new Error('Use https://: an administrator key must not be sent unencrypted.');
  return (method, path, body) => new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : JSON.stringify(body);
    const req = https.request(new URL(`/api/${path}`, base), {
      method, ca, rejectUnauthorized: !insecure, timeout: 30000,
      headers: {
        Authorization: `Basic ${Buffer.from(`${key}:${secret}`).toString('base64')}`,
        ...(data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {}),
      },
    }, res => {
      let text = '';
      res.setEncoding('utf8').on('data', c => { text += c; }).on('end', () => {
        let json;
        try { json = JSON.parse(text); } catch { /* reported below */ }
        if (res.statusCode < 200 || res.statusCode >= 300 || json === undefined) {
          reject(new Error(`${method} ${path}: HTTP ${res.statusCode}${json?.errorMessage || json?.message ? `: ${json.errorMessage ?? json.message}` : ''}`));
        } else resolve(json);
      });
    });
    req.on('timeout', () => req.destroy(new Error(`${method} ${path}: no answer in 30 s`)));
    req.on('error', reject);
    req.end(data);
  });
}

/**
 * Creates group `name` with the privileges and user `name` in it, and an API
 * key for the user. The privileges go to a group because before 26.7
 * OPNsense ignores "Deny config write" on a user that has other privileges
 * too. Removes what it made if a step fails.
 */
export async function createApiUser(api, { name, privileges }) {
  const offered = (await api('GET', 'auth/group/get')).group?.priv ?? {};
  const grant = privileges.filter(p => Object.hasOwn(offered, p));
  const missing = privileges.filter(p => !grant.includes(p));
  if (missing.includes(READ_ONLY)) throw new Error('This firewall does not offer "Deny config write"; nothing was created.');

  const rows = async what => (await api('POST', `auth/${what}/search`, { current: 1, rowCount: -1, searchPhrase: name })).rows ?? [];
  for (const what of ['user', 'group']) {
    if ((await rows(what)).some(r => r.name === name)) throw new Error(`A ${what} named "${name}" already exists; nothing was changed.`);
  }

  const undo = [];
  const add = async (what, fields) => {
    const r = await api('POST', `auth/${what}/add`, { [what]: fields });
    if (r.result !== 'saved' || !r.uuid) throw new Error(`Could not create the ${what}: ${JSON.stringify(r.validations ?? r)}`);
    undo.unshift(() => api('POST', `auth/${what}/del/${r.uuid}`, {}));
  };
  try {
    // A random password nobody knows: the user is for the API only.
    await add('user', { name, scrambled_password: '1', password: randomUUID(), descr: 'MCP server (API only)' });
    const uid = (await rows('user')).find(r => r.name === name)?.uid;
    if (!uid) throw new Error('The new user has no uid.');
    await add('group', { name, priv: grant.join(','), member: String(uid), description: 'MCP server privileges' });
    const also = await otherGroups(api, uid, name);
    if (also.length) {
      throw new Error(`The new user got uid ${uid}, which is also a member of ${also.map(g => `"${g}"`).join(', ')}, probably left there by a deleted user, `
        + 'so it would have those privileges too. Remove that uid from those groups in System > Access > Groups, then run this again.');
    }
    const made = await api('POST', `auth/user/add_api_key/${encodeURIComponent(name)}`, {});
    if (!made.key || !made.secret) throw new Error('OPNsense did not return an API key.');
    return { key: made.key, secret: made.secret, granted: grant, missing };
  } catch (error) {
    for (const step of undo) await step().catch(e => console.error(`Could not undo: ${e.message}`));
    throw error;
  }
}

/** Selected keys of an OPNsense option list ({ key: { value, selected } }). */
const selected = options => Object.keys(options ?? {}).filter(k => Number(options[k]?.selected) === 1);

/**
 * The other groups `uid` is a member of. OPNsense reuses the uid of a deleted
 * user, and a group can still list a deleted user's uid, so a new user could
 * get that group's privileges, such as those of admins.
 */
async function otherGroups(api, uid, own) {
  const groups = (await api('POST', 'auth/group/search', { current: 1, rowCount: -1, searchPhrase: '' })).rows ?? [];
  const found = [];
  for (const g of groups.filter(g => g.name !== own)) {
    const members = selected((await api('GET', `auth/group/get/${g.uuid}`)).group?.member);
    if (members.includes(String(uid))) found.push(g.name);
  }
  return found;
}

/**
 * Brings the group of a user made by createApiUser up to date (#231): sets its
 * privileges to exactly `privileges` (those this firewall offers), and leaves
 * the user, its members and its API keys alone. With `dryRun` only reads.
 * Returns what was, or would be, added and removed.
 */
export async function updateApiUser(api, { name, privileges, dryRun = false, newKey = false }) {
  const rows = async what => (await api('POST', `auth/${what}/search`, { current: 1, rowCount: -1, searchPhrase: name })).rows ?? [];
  const user = (await rows('user')).find(r => r.name === name);
  const group = (await rows('group')).find(r => r.name === name);
  if (!user || !group) throw new Error(`There is no ${!user ? 'user' : 'group'} named "${name}" to update; create it without --update. Nothing was changed.`);
  const current = (await api('GET', `auth/group/get/${group.uuid}`)).group ?? {};
  const members = selected(current.member);
  const uid = String(user.uid ?? '');
  if (!uid || !members.includes(uid)) {
    throw new Error(`User "${name}" is not a member of group "${name}", so they were not made by this script. Nothing was changed.`);
  }
  const others = members.filter(m => m !== uid);
  if (others.length) {
    throw new Error(`Group "${name}" also has other members (uid ${others.join(', ')}), whose privileges would change too. Nothing was changed.`);
  }
  const also = await otherGroups(api, uid, name);
  if (also.length) {
    throw new Error(`User "${name}" (uid ${uid}) is also a member of ${also.map(g => `"${g}"`).join(', ')}, so it has those privileges too. `
      + 'Remove it there in System > Access > Groups first. Nothing was changed.');
  }
  const offered = current.priv ?? {};
  const grant = privileges.filter(p => Object.hasOwn(offered, p));
  const missing = privileges.filter(p => !grant.includes(p));
  if (missing.includes(READ_ONLY)) throw new Error('This firewall does not offer "Deny config write"; nothing was changed.');
  const had = selected(offered);
  const added = grant.filter(p => !had.includes(p));
  const removed = had.filter(p => !grant.includes(p));
  const result = { added, removed, missing, changed: false };
  if (dryRun) return result;
  if (added.length || removed.length) {
    // The name makes OPNsense sync the group to the system; members and other fields stay as they are.
    const r = await api('POST', `auth/group/set/${group.uuid}`, { group: { name, priv: grant.join(',') } });
    if (r.result !== 'saved') throw new Error(`Could not change the group: ${JSON.stringify(r.validations ?? r)}`);
    const now = selected((await api('GET', `auth/group/get/${group.uuid}`)).group?.priv);
    if (now.length !== grant.length || grant.some(p => !now.includes(p))) {
      throw new Error(`OPNsense saved the group, but its privileges are not the ones sent. Check group "${name}" in System > Access > Groups.`);
    }
    result.changed = true;
  }
  if (newKey) {
    const made = await api('POST', `auth/user/add_api_key/${encodeURIComponent(name)}`, {});
    if (!made.key || !made.secret) throw new Error('The privileges were updated, but OPNsense did not return an API key.');
    Object.assign(result, { key: made.key, secret: made.secret });
  }
  return result;
}

const label = id => `${PRIVILEGES[id]?.name ?? id} (${id})`;

const USAGE = `Create an OPNsense API user for the MCP server, or bring one up to date.

  node create-api-user.mjs --host fw.example.net --name mcp --features firewall-rules,dns [--read-only]
  node create-api-user.mjs --host fw.example.net --name mcp --role viewer --update [--dry-run]

  --host <host>       the firewall; default: OPNSENSE_HOST
  --name <name>       name of the new user and group
  --features <list>   comma-separated features, or "all"
  --role <list>       instead of --features: the server's built-in roles, for a user that
                      matches OPNSENSE_ROLE: ${Object.keys(ROLES).join(', ')}
  --config-history    with --role: also "Diagnostics: Configuration History", which the NAT
                      tools need before 26.1. It allows downloading the whole configuration
  --read-only         leave out write-only privileges and add "Deny config write"
  --update            for a user this script made earlier: set its group's privileges to what
                      the same --role or --features need now, for example after an upgrade
                      of the server. The user and its API keys stay; no secret is shown
  --new-key           with --update: also add an API key to the user (a user can have several)
  --dry-run           show the privileges and stop; contacts nothing. With --update: show
                      what would be added and removed, reading the firewall but changing nothing
  --ca <file>         CA certificate (PEM) to trust; default: OPNSENSE_CA_PATH
  --insecure          do not check the certificate (test firewalls only)
  --list              list the features and their privileges

An administrator's API key is read from OPNSENSE_ADMIN_KEY and OPNSENSE_ADMIN_SECRET.
Background and limits: docs/PERMISSIONS.md`;

async function main(argv) {
  // Strict: a mistyped --read-only must stop the script, not create a user with write access.
  const { values: opt } = parseArgs({
    args: argv, strict: true, allowPositionals: false,
    options: {
      role: { type: 'string' }, 'config-history': { type: 'boolean' },
      host: { type: 'string' }, name: { type: 'string' }, features: { type: 'string' }, ca: { type: 'string' },
      'read-only': { type: 'boolean' }, 'dry-run': { type: 'boolean' }, insecure: { type: 'boolean' },
      update: { type: 'boolean' }, 'new-key': { type: 'boolean' },
      list: { type: 'boolean' }, help: { type: 'boolean' },
    },
  });
  if (!argv.length || opt.help) { console.log(USAGE); return; }
  if (opt.list) {
    for (const [f, p] of Object.entries(FEATURES)) {
      console.log(`${f}\n${p.read.map(id => `  ${label(id)}`).join('\n')}${p.write.map(id => `\n  ${label(id)}, to make changes`).join('')}${p.note ? `\n  Note: ${p.note}` : ''}`);
    }
    return;
  }
  const name = opt.name ?? '';
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(name)) throw new Error('--name: 1-32 letters, digits, ".", "_" or "-"');
  const list = value => (value ?? '').split(',').map(s => s.trim()).filter(Boolean);
  const wanted = list(opt.features);
  const roles = list(opt.role);
  if (opt.role !== undefined && (!roles.length || opt.features !== undefined || opt['read-only'])) {
    throw new Error('--role: a comma-separated list of roles, without --features or --read-only');
  }
  if (!roles.length && opt['config-history']) throw new Error('--config-history goes with --role; with --features it comes with nat and backups');
  if (!roles.length && !wanted.length) throw new Error('--features: a comma-separated list, or "all" (see --list), or --role');
  if (opt['new-key'] && !opt.update) throw new Error('--new-key goes with --update; a new user always gets a key');
  const { privileges, readOnly } = roles.length
    ? privilegesForRoles(roles, { configHistory: opt['config-history'] })
    : { privileges: privilegesFor(wanted.includes('all') ? Object.keys(FEATURES) : wanted, { readOnly: opt['read-only'] }), readOnly: opt['read-only'] ?? false };

  console.error(`Privileges for ${name}${readOnly ? ' (read-only)' : ''}:\n${privileges.map(p => `  ${label(p)}`).join('\n')}`);
  for (const p of privileges) if (PRIVILEGES[p]?.gives) console.error(`Careful: "${PRIVILEGES[p].name}" also allows ${PRIVILEGES[p].gives}.`);
  if (roles.length && !privileges.includes(CONFIG_HISTORY)) console.error(`Left out: ${label(CONFIG_HISTORY)}. Without it the NAT tools cannot read everything before 26.1, and list_backups and diff_backups cannot read the config history. Add it with --config-history.`);
  if (opt['dry-run'] && !opt.update) return;

  const host = opt.host ?? process.env.OPNSENSE_HOST;
  const { OPNSENSE_ADMIN_KEY: key, OPNSENSE_ADMIN_SECRET: secret } = process.env;
  if (!host) throw new Error('--host or OPNSENSE_HOST is required');
  if (!key || !secret) throw new Error('Set OPNSENSE_ADMIN_KEY and OPNSENSE_ADMIN_SECRET to an administrator\'s API key');
  const caFile = opt.ca ?? process.env.OPNSENSE_CA_PATH;
  const api = apiClient({ host, key, secret, insecure: opt.insecure, ca: caFile ? fs.readFileSync(caFile) : undefined });

  if (opt.update) {
    const u = await updateApiUser(api, { name, privileges, dryRun: opt['dry-run'], newKey: opt['new-key'] });
    for (const p of u.missing) console.error(`Not offered by this firewall, left out: ${label(p)}`);
    const dry = opt['dry-run'];
    for (const p of u.added) console.error(`${dry ? 'Would add' : 'Added'}: ${label(p)}`);
    for (const p of u.removed) console.error(`${dry ? 'Would remove' : 'Removed'}: ${label(p)}`);
    if (!u.added.length && !u.removed.length) console.error(`Group "${name}" already has these privileges.`);
    else if (!opt['dry-run']) console.error(`Updated group "${name}". Its user and API keys are unchanged.`);
    if (u.key) console.log(`\nNew API key for "${name}". The secret is shown only now:\nOPNSENSE_API_KEY=${u.key}\nOPNSENSE_API_SECRET=${u.secret}`);
    if (roles.length) console.log(`OPNSENSE_ROLE=${roles.join(',')}`);
    return;
  }
  const made = await createApiUser(api, { name, privileges });
  for (const p of made.missing) console.error(`Not offered by this firewall, left out: ${label(p)}`);
  console.error(`\nCreated user and group "${name}". The secret is shown only now:`);
  console.log(`OPNSENSE_API_KEY=${made.key}\nOPNSENSE_API_SECRET=${made.secret}${roles.length ? `\nOPNSENSE_ROLE=${roles.join(',')}` : ''}`);
  if (readOnly && !roles.length) console.error('\nAlso set OPNSENSE_READ_ONLY=true for the server: "Deny config write" does not stop every action.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  main(process.argv.slice(2)).catch(error => { console.error(`Error: ${error.message}`); process.exitCode = 1; });
}
