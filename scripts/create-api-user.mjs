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
    read: ['page-filter-snat-api', 'page-firewall-nat-portforward-edit', 'page-firewall-nat-1-1-edit', 'page-firewall-nat-npt'], write: [],
    note: 'Before 26.1 the NAT tools also need "Diagnostics: Configuration History" to read the rules the NAT API does not list; it allows downloading the whole configuration, so the script adds it only with --config-history. Changing port forwards and outbound rules before 26.1 also needs SSH',
  },
  dhcp: { read: ['page-dhcp-kea-v4', 'page-services-dnsforwarder', 'page-status-dhcpleases'], write: [], note: 'Only the privilege of the DHCP server you run is needed: Kea, Dnsmasq or ISC' },
  dns: { read: ['page-services-unbound', 'page-status-dnsoverview', 'page-diagnostics-networkinsight'], write: [] },
  routing: { read: ['page-system-gateways', 'page-system-gatewaygroups', 'page-diagnostics-routingtables'], write: [], note: '`delete_route` needs "All pages"' },
  interfaces: { read: ['page-status-interfaces', 'page-interfaces-assignnetworkports', 'page-interfaces-groups-edit', 'page-interfaces-vlan-edit', 'page-diagnostics-netstat', 'page-status-trafficgraph'], write: [] },
  vlans: { read: ['page-interfaces-vlan-edit'], write: [] },
  devices: { read: ['page-diagnostics-arptable', 'page-interfaces-vlan-edit', 'page-dhcp-kea-v4', 'page-services-dnsforwarder', 'page-status-dhcpleases', 'page-hostdiscovery'], write: [], note: 'As for `dhcp`, only the privilege of the DHCP server you run is needed. "Interfaces: Hostwatch" exists from 25.7.11 on' },
  diagnostics: {
    read: ['page-diagnostics-ping', 'page-diagnostics-traceroute', 'page-system-gateways', 'page-wireguard-config', 'page-wireguard-diagnostics', 'page-diagnostics-testport', 'page-status-trafficgraph'], write: [],
    note: 'A read-only user gets "VPN: WireGuard: Status" (25.7 and later) instead of "VPN: WireGuard: Configuration", which can read the private keys: `get_wireguard_status` then shows the tunnels only',
  },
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
  'page-filter-api': { name: 'Firewall: Rules', older: '26.1: Firewall: Rules [new]; 25.x: Firewall: Automation: Filter', gives: 'rolling back the stored rules before 26.1.11 and applying pending rule changes on 26.7, even with "Deny config write"' },
  'page-firewall-rules': { name: 'Firewall: Rules [legacy]', older: 'before 26.7: Firewall: Rules' },
  'page-firewall-categories': { name: 'Firewall: Categories' },
  'page-firewall-aliases': { name: 'Firewall: Aliases', gives: 'reading the user names and passwords of URL table aliases and the GeoIP download key' },
  'page-firewall-alias-edit': { name: 'Firewall: Alias: Edit' },
  'page-diagnostics-tables': { name: 'Diagnostics: PF Table IP addresses', gives: 'saving the contents of host and network aliases before 26.7.1, even with "Deny config write"' },
  'page-diagnostics-logs-firewall-dynamic': { name: 'Diagnostics: Logs: Firewall: Live View' },
  'page-diagnostics-showstates': { name: 'Diagnostics: Show States', gives: 'dropping firewall states, even with "Deny config write"' },
  'page-diagnostics-logs-system': { name: 'Diagnostics: Logs: System', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-diagnostics-logs-gateways': { name: 'Diagnostics: Logs: Gateways', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-status-systemlogs-routing': { name: 'Status: System logs: Routing', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-diagnostics-logs-firewall-general': { name: 'Diagnostics: Log: Firewall: General', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-diagnostics-logs-resolver': { name: 'Services: Unbound DNS: Log File', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-diagnostics-logs-dnsmasq': { name: 'Services: Dnsmasq DNS/DHCP: Log File', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-diagnostics-logs-kea': { name: 'Services: DHCP: Kea Log File', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-diagnostics-logs-dhcp': { name: 'Diagnostics: Logs: DHCP', older: '25.x only: ISC DHCP', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-status-systemlogs-ntpd': { name: 'Status: System logs: NTP', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-wireguard-logs': { name: 'VPN: WireGuard: Log', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-status-systemlogs-openvpn': { name: 'Status: System logs: OpenVPN', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-status-systemlogs-ipsecvpn': { name: 'Status: System logs: IPsec VPN', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-status-systemlogs-ppp': { name: 'Status: System logs: PPP', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-status-systemlogs-portalauth': { name: 'Status: System logs: Captive portal', gives: 'clearing the log before 26.7.10, even with "Deny config write"' },
  'page-filter-snat-api': { name: 'Firewall: NAT: Source NAT', older: '25.x: Firewall: Automation: Source NAT', gives: 'rolling back the stored rules before 26.1.11 and applying pending rule changes on 26.7, even with "Deny config write"' },
  'page-firewall-nat-portforward-edit': { name: 'Firewall: NAT: Destination NAT', older: '25.x: Firewall: NAT: Port Forward: Edit', gives: 'rolling back the stored rules before 26.1.11 and applying pending rule changes on 26.7, even with "Deny config write"' },
  'page-firewall-nat-1-1-edit': { name: 'Firewall: NAT: 1:1', gives: 'rolling back the stored rules before 26.1.11 and applying pending rule changes on 26.7, even with "Deny config write"' },
  'page-firewall-nat-npt': { name: 'Firewall: NAT: NPTv6', gives: 'rolling back the stored rules before 26.1.11 and applying pending rule changes on 26.7, even with "Deny config write"' },
  'page-diagnostics-configurationhistory': { name: 'Diagnostics: Configuration History', gives: 'downloading the whole configuration, with its password hashes and keys, and reverting to an older one' },
  'page-dhcp-kea-v4': { name: 'Services: DHCP: Kea(v4)', gives: 'stopping Kea, even with "Deny config write", and reading the DDNS key secret from 26.1.5 on' },
  'page-services-dnsforwarder': { name: 'Services: Dnsmasq DNS/DHCP: Settings', gives: 'stopping Dnsmasq, even with "Deny config write"' },
  'page-status-dhcpleases': { name: 'Services: ISC DHCPv4: Leases', older: '25.x: Status: DHCP leases', gives: 'deleting DHCP leases, even with "Deny config write"' },
  'page-services-unbound': { name: 'Services: Unbound', older: '25.x: Services: Unbound (MVC)', gives: 'stopping Unbound, and saving the blocklist before 26.7.1, even with "Deny config write"' },
  'page-system-gateways': { name: 'System: Gateways', gives: 'applying the gateway settings again, even with "Deny config write"' },
  'page-system-gatewaygroups': { name: 'System: Gateway Groups', gives: 'applying the gateway groups again, even with "Deny config write"' },
  'page-diagnostics-routingtables': { name: 'Diagnostics: Routing tables' },
  'page-status-interfaces': { name: 'Status: Interfaces', gives: 'reconfiguring an interface, even with "Deny config write"' },
  'page-interfaces-assignnetworkports': { name: 'Interfaces: Assign network ports', gives: 'applying pending interface assignments before 26.7.5, even with "Deny config write"' },
  'page-interfaces-groups-edit': { name: 'Firewall: Groups', older: '25.1: Interfaces: Groups: Edit', gives: 'applying the interface groups again, even with "Deny config write"' },
  'page-interfaces-vlan-edit': { name: 'Interfaces: VLAN', gives: 'applying the VLAN settings again, even with "Deny config write"' },
  'page-diagnostics-arptable': { name: 'Diagnostics: ARP Table' },
  'page-diagnostics-ping': { name: 'Diagnostics: Ping', gives: 'running ping jobs from the firewall' },
  'page-diagnostics-traceroute': { name: 'Diagnostics: Traceroute', gives: 'running traceroute from the firewall' },
  'page-wireguard-config': { name: 'VPN: WireGuard: Configuration', older: '25.1: VPN: WireGuard', gives: 'reading WireGuard private keys' },
  'page-wireguard-diagnostics': { name: 'VPN: WireGuard: Status', older: 'not in 25.1', gives: 'stopping WireGuard, even with "Deny config write"' },
  'page-diagnostics-packetcapture': { name: 'Diagnostics: Packet Capture', gives: 'capturing traffic, contents included' },
  'page-system-firmware-manualupdate': { name: 'System: Firmware', gives: 'updating the firewall, installing plugins and rebooting, even with "Deny config write"' },
  'page-system-status': { name: 'System: Status', gives: 'dismissing alerts before 26.7.9, even with "Deny config write"' },
  'page-diagnostics-system-activity': { name: 'Diagnostics: System Activity' },
  'page-diagnostics-health': { name: 'Diagnostics: System Health', gives: 'deleting the recorded history, even with "Deny config write"' },
  'page-status-services': { name: 'Status: Services', gives: 'starting, stopping and restarting any service, even with "Deny config write"' },
  'page-status-dnsoverview': { name: 'Status: DNS Overview', gives: 'resetting the DNS statistics, even with "Deny config write"' },
  'page-diagnostics-networkinsight': { name: 'Diagnostics: Network Insight', gives: 'reading the recorded traffic flows' },
  'page-diagnostics-netstat': { name: 'Diagnostics: Netstat' },
  'page-status-trafficgraph': { name: 'Reporting: Traffic' },
  'page-hostdiscovery': { name: 'Interfaces: Hostwatch', older: 'before 26.7: Interfaces: Neighbors: Automatic discovery', gives: 'stopping host discovery, even with "Deny config write"' },
  'page-diagnostics-testport': { name: 'Diagnostics: Test Port', gives: 'opening test connections from the firewall' },
  'page-status-openvpn': { name: 'Status: OpenVPN', gives: 'disconnecting users and restarting OpenVPN, even with "Deny config write"' },
  'page-status-ipsec': { name: 'Status: IPsec', gives: 'connecting and disconnecting tunnels, even with "Deny config write"' },
  'page-snapshots': { name: 'System: Snapshots', gives: 'creating, activating and deleting snapshots, even with "Deny config write"' },
  'page-services-monit': { name: 'Services: Monit', older: 'before 26.7: WebCfg - Services: Monit System Monitoring page', gives: 'reading the mail server and Monit web interface passwords, and before 26.1.11 running any program as root through Monit checks' },
  'page-services-haproxy': { name: 'Services: HAProxy', gives: 'stopping HAProxy, even with "Deny config write", and reading its user passwords' },
  'page-system-certmanager': { name: 'System: Trust: Certificates', older: 'before 26.7: System: Certificate Manager', gives: 'reading certificate private keys' },
  'page-services-acmeclient': { name: 'Services: ACME Client', gives: 'reading ACME account keys and DNS provider credentials' },
};

/** Lets the holder download the whole configuration, so a role gets it only on request. */
export const CONFIG_HISTORY = 'page-diagnostics-configurationhistory';

/**
 * What a read-only user leaves out (GHSA-96g5-fph4-vmmr): these allow more than
 * reading despite "Deny config write", or read secrets. `from`: the release from
 * which OPNsense checks "Deny config write" for it, so it is kept there.
 */
export const NOT_READ_ONLY = {
  // Saves, changes or operates something without checking "Deny config write"
  // (kept from the release that checks it)
  'page-diagnostics-tables': { keepFrom: '26.7.1' },
  'page-filter-api': { keepFrom: '26.1.11', keepUntil: '26.7' },
  'page-filter-snat-api': { keepFrom: '26.1.11', keepUntil: '26.7' },
  'page-firewall-nat-1-1-edit': { keepFrom: '26.1.11', keepUntil: '26.7' },
  'page-firewall-nat-npt': { keepFrom: '26.1.11', keepUntil: '26.7' },
  'page-firewall-nat-portforward-edit': { keepFrom: '26.1.11', keepUntil: '26.7' },  // no API before 26.1
  'page-interfaces-assignnetworkports': { keepFrom: '26.7.5' },  // no API before 26.7
  'page-system-status': { keepFrom: '26.7.9' },
  'page-diagnostics-logs-system': { keepFrom: '26.7.10' },
  'page-diagnostics-logs-gateways': { keepFrom: '26.7.10' },
  'page-status-systemlogs-routing': { keepFrom: '26.7.10' },
  'page-diagnostics-logs-firewall-general': { keepFrom: '26.7.10' },
  'page-diagnostics-logs-resolver': { keepFrom: '26.7.10' },
  'page-diagnostics-logs-dnsmasq': { keepFrom: '26.7.10' },
  'page-diagnostics-logs-kea': { keepFrom: '26.7.10' },
  'page-diagnostics-logs-dhcp': { keepFrom: '26.7.10' },
  'page-status-systemlogs-ntpd': { keepFrom: '26.7.10' },
  'page-wireguard-logs': { keepFrom: '26.7.10' },
  'page-status-systemlogs-openvpn': { keepFrom: '26.7.10' },
  'page-status-systemlogs-ipsecvpn': { keepFrom: '26.7.10' },
  'page-status-systemlogs-ppp': { keepFrom: '26.7.10' },
  'page-status-systemlogs-portalauth': { keepFrom: '26.7.10' },
  'page-system-firmware-manualupdate': {},
  'page-snapshots': {},
  'page-status-services': {},
  'page-status-openvpn': {},
  'page-status-ipsec': {},
  'page-diagnostics-showstates': {},
  'page-status-dhcpleases': {},
  'page-services-unbound': {},
  'page-status-dnsoverview': {},
  'page-services-dnsforwarder': {},
  'page-dhcp-kea-v4': {},
  'page-hostdiscovery': {},
  'page-wireguard-diagnostics': {},
  'page-services-haproxy': {},
  'page-status-interfaces': {},
  'page-interfaces-vlan-edit': {},
  'page-interfaces-groups-edit': {},
  'page-system-gateways': {},
  'page-system-gatewaygroups': {},
  'page-diagnostics-health': {},
  'page-diagnostics-ping': {},
  'page-diagnostics-traceroute': {},
  'page-diagnostics-testport': {},
  'page-diagnostics-packetcapture': {},
  // Reads secrets
  'page-firewall-aliases': {},
  'page-wireguard-config': {},
  'page-system-certmanager': {},
  'page-services-acmeclient': {},
  'page-services-monit': {},
  [CONFIG_HISTORY]: {},
};

/**
 * Whether `version` ("26.7.11", "OPNsense 26.7.11p3-amd64") is `from` ("26.1.11") or
 * later. An unknown version is not: a read-only user then leaves the privilege out.
 */
function atLeast(version, from) {
  const v = String(version ?? '').match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  // Only community releases (YY.1, YY.7) are compared. A Business Edition (YY.4, YY.10) is
  // built on an earlier community release, so it counts as unknown.
  if (!v || !['1', '7'].includes(v[2])) return false;
  const have = [Number(v[1]), Number(v[2]), Number(v[3] ?? 0)];
  const want = [...from.split('.').map(Number), 0, 0].slice(0, 3);
  for (let i = 0; i < 3; i++) if (have[i] !== want[i]) return have[i] > want[i];
  return true;
}

/** Whether a read-only user on `version` may have `id`. */
function safeForReadOnly(id, version) {
  const rule = NOT_READ_ONLY[id];
  if (!rule) return true;
  // keepUntil: a later release line lost the check again (26.7 rebuilt the rule apply without it).
  if (rule.keepFrom) return atLeast(version, rule.keepFrom) && !(rule.keepUntil && atLeast(version, rule.keepUntil));
  return false;
}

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
export function privilegesForRoles(names, { configHistory = false, version } = {}) {
  for (const n of names) if (!Object.hasOwn(ROLES, n)) throw new Error(`Unknown role "${n}". Roles: ${Object.keys(ROLES).join(', ')}`);
  const roles = names.map(n => ROLES[n]);
  const readOnly = roles.every(r => r.readOnly);
  const keep = configHistory || roles.some(r => r.configHistory);
  const ids = roles.flatMap(r => privilegesFor(r.features, { write: !!r.write, configHistory: keep }));
  const all = [...new Set(ids)].filter(id => keep || id !== CONFIG_HISTORY);
  return { readOnly, privileges: readOnly ? readOnlyPrivileges(all, { configHistory: keep, version }) : all };
}

/** Without what a read-only user must not have, plus "Deny config write". */
function readOnlyPrivileges(ids, { configHistory = false, version } = {}) {
  const kept = ids.filter(id => {
    if (id === CONFIG_HISTORY) return configHistory;
    return safeForReadOnly(id, version);
  });
  return [...new Set([...kept, READ_ONLY])];
}

/**
 * The privilege IDs for `features`, without duplicates. `readOnly`: no write
 * privileges, none of NOT_READ_ONLY (except Configuration History with
 * `configHistory`), and "Deny config write". `version`: the firewall's, for
 * privileges that are safe from some release on.
 */
export function privilegesFor(features, { readOnly = false, write = !readOnly, configHistory = false, version } = {}) {
  const ids = [...BASE];
  for (const f of features) {
    if (!Object.hasOwn(FEATURES, f)) throw new Error(`Unknown feature "${f}". Features: ${Object.keys(FEATURES).join(', ')}`);
    ids.push(...FEATURES[f].read, ...(write ? FEATURES[f].write : []));
  }
  if (configHistory) ids.push(CONFIG_HISTORY);
  return readOnly ? readOnlyPrivileges(ids, { configHistory, version }) : [...new Set(ids)];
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

/** The firewall's version, such as "OPNsense 26.7.11p3-amd64", or undefined. 25.1 spells the path in camelCase. */
export async function firewallVersion(api) {
  for (const path of ['diagnostics/system/system_information', 'diagnostics/system/systemInformation']) {
    try {
      const v = (await api('GET', path))?.versions?.[0];
      if (typeof v === 'string' && v) return v;
    } catch { /* try the other spelling */ }
  }
  return undefined;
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
  // Privileges given to the user itself add to the group's, and before 26.7 they also make
  // OPNsense ignore "Deny config write" for it.
  const own = selected((await api('GET', `auth/user/get/${user.uuid}`)).user?.priv);
  if (own.length) {
    throw new Error(`User "${name}" also has privileges of its own (${own.join(', ')}), which this script does not manage. `
      + 'Remove them in System > Access > Users first. Nothing was changed.');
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
  --config-history    also "Diagnostics: Configuration History", which the NAT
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
  if (!roles.length && !wanted.length) throw new Error('--features: a comma-separated list, or "all" (see --list), or --role');
  if (opt['new-key'] && !opt.update) throw new Error('--new-key goes with --update; a new user always gets a key');
  const features = wanted.includes('all') ? Object.keys(FEATURES) : wanted;
  const configHistory = opt['config-history'] ?? false;
  const compute = version => (roles.length
    ? privilegesForRoles(roles, { configHistory, version })
    : { privileges: privilegesFor(features, { readOnly: opt['read-only'], configHistory, version }), readOnly: opt['read-only'] ?? false });
  const show = ({ privileges, readOnly }, version) => {
    console.error(`Privileges for ${name}${readOnly ? ' (read-only)' : ''}:\n${privileges.map(p => `  ${label(p)}`).join('\n')}`);
    for (const p of privileges) if (PRIVILEGES[p]?.gives) console.error(`Careful: "${PRIVILEGES[p].name}" also allows ${PRIVILEGES[p].gives}.`);
    if (readOnly) {
      const out = Object.keys(NOT_READ_ONLY).filter(id => id !== CONFIG_HISTORY && !privileges.includes(id) && privilegesFor(features.length ? features : Object.keys(FEATURES), { write: false }).includes(id));
      for (const id of out) {
        const r = NOT_READ_ONLY[id];
        const when = r.keepFrom ? (r.keepUntil ? ` (kept from ${r.keepFrom} until before ${r.keepUntil}` : ` (kept from ${r.keepFrom} on`) : '';
        console.error(`Left out for a read-only user: ${label(id)}, which allows ${PRIVILEGES[id].gives}${when ? `${when}${version ? '' : '; the version is read when the script contacts the firewall'})` : ''}.`);
      }
    }
    if (!privileges.includes(CONFIG_HISTORY)) console.error(`Left out: ${label(CONFIG_HISTORY)}. Without it the NAT tools cannot read everything before 26.1, and list_backups and diff_backups cannot read the config history. Add it with --config-history.`);
  };
  if (opt['dry-run'] && !opt.update) { show(compute()); return; }

  const host = opt.host ?? process.env.OPNSENSE_HOST;
  const { OPNSENSE_ADMIN_KEY: key, OPNSENSE_ADMIN_SECRET: secret } = process.env;
  if (!host) throw new Error('--host or OPNSENSE_HOST is required');
  if (!key || !secret) throw new Error('Set OPNSENSE_ADMIN_KEY and OPNSENSE_ADMIN_SECRET to an administrator\'s API key');
  const caFile = opt.ca ?? process.env.OPNSENSE_CA_PATH;
  const api = apiClient({ host, key, secret, insecure: opt.insecure, ca: caFile ? fs.readFileSync(caFile) : undefined });
  const version = await firewallVersion(api);
  const { privileges, readOnly } = compute(version);
  show({ privileges, readOnly }, version);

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
