// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// A tool that only reads may send GET and the five POST reads, nothing else,
// whatever the mode or role (#238). Real client; only its HTTP transport is faked.
import { describe, it, expect } from '@jest/globals';
import { OPNSenseAPIClient, readOnlyTool } from '../../src/api/client.js';

const baseConfig = (o: object) => ({ host: 'https://fw.example.net', apiKey: 'k', apiSecret: 's', ...o });

describe('a tool that only reads (#238)', () => {
  const client = () => {
    const c = new OPNSenseAPIClient(baseConfig({}));
    const sent: string[] = [];
    (c as any).axios.defaults.adapter = async (config: any) => {
      sent.push(`${String(config.method).toUpperCase()} ${config.url}`);
      return { status: 200, statusText: 'OK', headers: {}, config, data: { rows: [{ a: 'Alpha beta' }, { a: 'gamma' }] } };
    };
    return { c, sent };
  };

  it('may send GET and the POST reads', async () => {
    const { c, sent } = client();
    await readOnlyTool.run({ tool: 'list_x' }, async () => {
      await c.get('/core/system/status');
      await c.post('/diagnostics/firewall/query_states', {});
    });
    expect(sent).toEqual(['GET /core/system/status', 'POST /diagnostics/firewall/query_states']);
  });

  it.each([
    ['POST', (c: OPNSenseAPIClient) => c.post('/firewall/filter/apply')],
    ['POST', (c: OPNSenseAPIClient) => c.post('/firewall/filter/search_rule', {})],
    ['PUT', (c: OPNSenseAPIClient) => c.put('/x/y/z', {})],
    ['DELETE', (c: OPNSenseAPIClient) => c.delete('/x/y/z')],
  ])('may not send %s, and sends nothing', async (method, send) => {
    const { c, sent } = client();
    await expect(readOnlyTool.run({ tool: 'list_x' }, () => send(c))).rejects.toThrow(`list_x only reads, so it may not send ${method}`);
    expect(sent).toEqual([]);
  });

  it('searches with GET, and filters rows by every word of the phrase', async () => {
    const { c, sent } = client();
    const res = await readOnlyTool.run({ tool: 'list_x' }, () => c.search('/kea/leases4/search', { searchPhrase: 'beta ALPHA' }));
    expect(sent).toEqual(['GET /kea/leases4/search?current=1&rowCount=-1&searchPhrase=beta+ALPHA']);
    expect(res.rows).toEqual([{ a: 'Alpha beta' }]);
  });
});
