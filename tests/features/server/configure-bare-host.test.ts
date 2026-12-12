// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// `configure` must accept the bare hostname or IP its schema asks for, as
// the OPNSENSE_HOST path does. Points it at a closed port on 127.0.0.1, so
// the connection is refused at once: what matters is that the host is not
// rejected as an invalid URL first.
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import net from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

let client: Client;
let closedPort: number;

beforeAll(async () => {
  closedPort = await new Promise<number>((resolve) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });
  const repo = process.cwd();
  const env = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
  const transport = new StdioClientTransport({
    command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
    cwd: repo, stderr: 'ignore', env: { ...env, BACKUP_ENABLED: 'false', IAC_ENABLED: 'false' },
  });
  client = new Client({ name: 'configure-host-test', version: '0' });
  await client.connect(transport);
}, 60000);

afterAll(async () => { await client?.close(); });

async function configure(host: string): Promise<string> {
  try {
    const r = await client.callTool({ name: 'configure', arguments: { host, apiKey: 'k', apiSecret: 's', verifySsl: false } }) as { content: Array<{ text: string }> };
    return r.content[0].text;
  } catch (e) {
    return (e as Error).message;
  }
}

describe('configure host', () => {
  it('accepts a bare IP with a port', async () => {
    const text = await configure(`127.0.0.1:${closedPort}`);
    expect(text).not.toMatch(/Invalid URL|invalid_format|Invalid url/i);
    expect(text).toMatch(/ECONNREFUSED|connect|Failed/i);
  }, 30000);

  it('still rejects a host that is not a URL even with https:// added', async () => {
    const text = await configure('not a host');
    expect(text).toMatch(/Invalid|url/i);
  }, 30000);
});
