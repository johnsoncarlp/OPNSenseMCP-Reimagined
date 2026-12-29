// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The Streamable HTTP endpoint (/mcp): request bodies are capped, bad JSON
// is a 400, and only an initialize request may create a transport (and so a
// Server). Runs the transport server on 127.0.0.1 with a minimal MCP Server.
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import net from 'net';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { SSETransportServer, MAX_BODY_BYTES } from '../../src/transports/SSETransportServer.js';

let http: SSETransportServer;
let base: string;
let connections = 0;

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });
}

beforeAll(async () => {
  const port = await freePort();
  http = new SSETransportServer({ port, host: '127.0.0.1' });
  http.onConnection(async (transport) => {
    connections++;
    await new Server({ name: 'test', version: '0' }, { capabilities: { tools: {} } }).connect(transport);
  });
  await http.start();
  base = `http://127.0.0.1:${port}/mcp`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => ((http as any).server ? (http as any).server.close(() => resolve()) : resolve()));
});

const headers = { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' };
const post = (body: string, extra: Record<string, string> = {}) => fetch(base, { method: 'POST', headers: { ...headers, ...extra }, body });
const initialize = JSON.stringify({
  jsonrpc: '2.0', id: 1, method: 'initialize',
  params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '0' } },
});

describe('/mcp request handling', () => {
  it('refuses a body over the limit with 413, without a transport', async () => {
    const before = connections;
    const res = await post(JSON.stringify({ pad: 'x'.repeat(MAX_BODY_BYTES) }));
    expect(res.status).toBe(413);
    expect(connections).toBe(before);
  });

  it('answers bad JSON with 400 and a JSON-RPC parse error', async () => {
    const res = await post('{not json');
    expect(res.status).toBe(400);
    expect((await res.json()).error.code).toBe(-32700);
  });

  it('refuses a non-initialize request without a session, without a transport', async () => {
    const before = connections;
    const res = await post(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }));
    expect(res.status).toBe(400);
    expect(connections).toBe(before);
  });

  it('answers an unknown session id with 404', async () => {
    const res = await post(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }), { 'mcp-session-id': 'no-such-session' });
    expect(res.status).toBe(404);
  });

  it('still starts a session on initialize', async () => {
    const before = connections;
    const res = await post(initialize);
    expect(res.status).toBe(200);
    expect(res.headers.get('mcp-session-id')).toMatch(/^[0-9a-f-]{36}$/);
    expect(connections).toBe(before + 1);
    await res.body?.cancel();
  });
});
