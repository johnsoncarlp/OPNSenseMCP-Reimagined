// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * The HTTP transports must not be drivable by a web page: no blanket CORS,
 * foreign Origin and Host headers refused, and a bearer token when
 * MCP_AUTH_TOKEN is set (required off loopback). Listens on 127.0.0.1 only.
 */
import { describe, it, expect, afterEach } from '@jest/globals';
import { createServer, request } from 'http';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { SSETransportServer } from '../../src/transports/SSETransportServer.js';
import type { TransportOptions } from '../../src/transports/types.js';

const INIT = JSON.stringify({
  jsonrpc: '2.0', id: 1, method: 'initialize',
  params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } },
});

function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const port = (s.address() as any).port;
      s.close(() => resolve(port));
    });
  });
}

interface Reply { status: number; headers: Record<string, any>; body: string }

function send(port: number, opts: { method: string; path: string; headers?: Record<string, string>; body?: string }): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = request({
      host: '127.0.0.1', port, method: opts.method, path: opts.path,
      headers: { Host: `127.0.0.1:${port}`, ...opts.headers },
    }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; if (res.headers['content-type']?.includes('event-stream')) res.destroy(); });
      const done = () => resolve({ status: res.statusCode!, headers: res.headers, body });
      res.on('end', done);
      res.on('close', done);
    });
    req.on('error', reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

const initialize = (port: number, headers: Record<string, string> = {}) => send(port, {
  method: 'POST', path: '/mcp', body: INIT,
  headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', ...headers },
});

let running: SSETransportServer | null = null;

async function start(options: TransportOptions = {}): Promise<number> {
  const port = await freePort();
  running = new SSETransportServer({ port, host: '127.0.0.1', ...options });
  running.onConnection(async (transport) => {
    await new Server({ name: 'test', version: '0.0.0' }, { capabilities: { tools: {} } }).connect(transport);
  });
  await running.start();
  return port;
}

afterEach(async () => {
  const srv = (running as any)?.server;
  running = null;
  if (srv) await new Promise((r) => { srv.closeAllConnections?.(); srv.close(r); });
});

describe('HTTP transport without a token (loopback)', () => {
  it('sends no CORS header to a cross-origin preflight', async () => {
    const port = await start();
    const r = await send(port, {
      method: 'OPTIONS', path: '/mcp',
      headers: { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type' },
    });
    expect(r.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('refuses initialize from a foreign web page', async () => {
    const port = await start();
    const r = await initialize(port, { Origin: 'https://evil.example' });
    expect(r.status).toBe(403);
    expect(r.headers['mcp-session-id']).toBeUndefined();
  });

  it('refuses a foreign Host header (DNS rebinding)', async () => {
    const port = await start();
    const r = await initialize(port, { Host: `rebind.evil.example:${port}` });
    expect(r.status).toBe(403);
  });

  it('refuses the legacy SSE stream from a foreign page', async () => {
    const port = await start();
    const r = await send(port, { method: 'GET', path: '/sse', headers: { Origin: 'https://evil.example' } });
    expect(r.status).toBe(403);
  });

  it('still serves a local client that sends no Origin', async () => {
    const port = await start();
    const r = await initialize(port);
    expect(r.status).toBe(200);
    expect(r.headers['mcp-session-id']).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('accepts localhost as the Host name', async () => {
    const port = await start();
    const r = await initialize(port, { Host: `localhost:${port}` });
    expect(r.status).toBe(200);
  });

  it('serves an origin listed in MCP_CORS_ORIGIN, with CORS headers for it only', async () => {
    const port = await start({ corsOrigin: 'http://localhost:6274' });
    const pre = await send(port, { method: 'OPTIONS', path: '/mcp', headers: { Origin: 'http://localhost:6274' } });
    expect(pre.status).toBe(204);
    expect(pre.headers['access-control-allow-origin']).toBe('http://localhost:6274');
    const r = await initialize(port, { Origin: 'http://localhost:6274' });
    expect(r.status).toBe(200);
    const other = await initialize(port, { Origin: 'https://evil.example' });
    expect(other.status).toBe(403);
  });

  it('refuses to listen off loopback without a token', async () => {
    const s = new SSETransportServer({ port: await freePort(), host: '0.0.0.0' });
    await expect(s.start()).rejects.toThrow(/MCP_AUTH_TOKEN/);
  });

  it('refuses MCP_CORS_ORIGIN=* without a token', async () => {
    const s = new SSETransportServer({ port: await freePort(), host: '127.0.0.1', corsOrigin: '*' });
    await expect(s.start()).rejects.toThrow(/MCP_AUTH_TOKEN/);
  });
});

describe('HTTP transport with MCP_AUTH_TOKEN', () => {
  const token = 'test-token-0123456789abcdef';

  it('refuses a request without the token', async () => {
    const port = await start({ authToken: token });
    expect((await initialize(port)).status).toBe(401);
    expect((await initialize(port, { Authorization: 'Bearer wrong' })).status).toBe(401);
    expect((await send(port, { method: 'GET', path: '/sse' })).status).toBe(401);
  });

  it('serves a request with the token', async () => {
    const port = await start({ authToken: token });
    const r = await initialize(port, { Authorization: `Bearer ${token}` });
    expect(r.status).toBe(200);
  });

  it('keeps /health open for container health checks', async () => {
    const port = await start({ authToken: token });
    expect((await send(port, { method: 'GET', path: '/health' })).status).toBe(200);
  });
});
