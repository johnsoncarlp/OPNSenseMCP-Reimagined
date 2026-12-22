// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * A read-only user from create-api-user.mjs leaves out privileges that allow
 * more than reading (GHSA-96g5-fph4-vmmr). A 403 on their paths names the
 * privilege and why it is left out, instead of a bare "Forbidden".
 */
import { describe, it, expect, jest } from '@jest/globals';

const get = jest.fn<(...args: any[]) => Promise<any>>();
const post = jest.fn<(...args: any[]) => Promise<any>>();
jest.unstable_mockModule('axios', () => ({
  default: {
    create: jest.fn(() => ({
      get, post,
      interceptors: { request: { use: jest.fn() }, response: { use: jest.fn() } },
    })),
  },
}));

const { OPNSenseAPIClient } = await import('../../src/api/client.js');
const client = () => new OPNSenseAPIClient({ host: 'https://192.0.2.1', apiKey: 'key', apiSecret: 'secret' });
const forbidden = { status: 403, statusText: 'Forbidden', headers: {}, data: { status: 403, message: 'Forbidden' } };

describe('a refused privilege', () => {
  it.each([
    ['post', '/firewall/alias_util/list/blocked', /"Diagnostics: PF Table IP addresses".*26\.7/],
    ['get', '/wireguard/general/get', /"VPN: WireGuard: Configuration".*private keys/],
    ['get', '/trust/cert/search', /"System: Trust: Certificates".*private keys/],
    ['get', '/acmeclient/settings/get', /"Services: ACME Client"/],
    ['get', '/core/backup/backups/this', /"Diagnostics: Configuration History".*--config-history/],
    ['get', '/core/firmware/status', /"System: Firmware".*rebooting/],
    ['get', '/firewall/filter/search_rule', /"Firewall: Rules".*rolling back.*26\.1\.11/],
    ['get', '/firewall/alias/export', /"Firewall: Aliases".*passwords/],
    ['get', '/firewall/alias/searchItem', /"Firewall: Aliases"/],
    ['get', '/kea/leases4/search', /"Services: DHCP: Kea\(v4\)".*DDNS key secret.*26\.1\.5/],
    ['get', '/unbound/settings/get', /"Services: Unbound".*blocklist.*26\.7\.1/],
    ['get', '/haproxy/settings/get', /"Services: HAProxy".*passwords/],
    ['get', '/diagnostics/packet_capture/search_jobs', /"Diagnostics: Packet Capture".*contents/],
    ['get', '/firewall/alias_util/list/x', /"Diagnostics: PF Table IP addresses".*26\.7\.1,/],
    ['get', '/monit/settings/get', /"Services: Monit".*passwords/],
    ['get', '/wireguard/service/show', /"VPN: WireGuard: Status \(on 25\.1: VPN: WireGuard\)".*25\.7/],
  ])('%s %s names it', async (method, path, message) => {
    (method === 'get' ? get : post).mockResolvedValueOnce(forbidden);
    const c = client();
    await expect(method === 'get' ? c.get(path) : c.post(path, {})).rejects.toThrow(message);
  });

  it('still says the read key was refused when it names the privilege (#234)', async () => {
    get.mockResolvedValueOnce(forbidden);
    const c = new OPNSenseAPIClient({ host: 'https://192.0.2.1', apiKey: 'key', apiSecret: 'secret', keyName: 'OPNSENSE_READ_API_KEY' });
    await expect(c.get('/core/firmware/status')).rejects.toThrow(/"System: Firmware".*refused for the read key, OPNSENSE_READ_API_KEY/);
  });

  it('names the privilege for a refused download too (the NAT fallback reads the config backup)', async () => {
    get.mockResolvedValueOnce({ status: 403, statusText: 'Forbidden', headers: {}, data: Buffer.from('{"status":403,"message":"Forbidden"}') });
    await expect(client().getBinary('/core/backup/download/this')).rejects.toThrow(/"Diagnostics: Configuration History".*--config-history/);
  });

  it('leaves other refusals as OPNsense words them', async () => {
    get.mockResolvedValueOnce(forbidden);
    await expect(client().get('/firewall/category/search_item')).rejects.toThrow(/^Forbidden$/);
    // Kept for a read-only user since #238: a refusal is OPNsense's own.
    for (const path of ['/diagnostics/log/core/system', '/interfaces/assignment/search_item', '/core/service/search', '/routes/gateway/status']) {
      get.mockResolvedValueOnce(forbidden);
      await expect(client().get(path)).rejects.toThrow(/^Forbidden$/);
    }
    get.mockResolvedValueOnce(forbidden);
    await expect(client().get('/firewall/alias/reconfigure')).rejects.toThrow(/^Forbidden$/);
  });
});
