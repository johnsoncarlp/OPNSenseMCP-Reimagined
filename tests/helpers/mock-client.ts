// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { jest } from '@jest/globals';
import { OPNSenseAPIClient, readOnlyTool } from '../../src/api/client.js';

/**
 * Mock client: answers by path prefix, records every call. Like the real
 * client, a tool that only reads may send GET and the POST reads only (#238);
 * search() is recorded as a GET with its parameters as the body.
 */
export function mock(routes: Record<string, unknown>, opts: { dryRun?: boolean } = {}) {
  const calls: [string, string, any][] = [];
  const answer = (method: string, p: string, body?: any) => {
    calls.push([method, p, body]);
    const key = Object.keys(routes).sort((a, b) => b.length - a.length).find(k => p.startsWith(k));
    const scope = readOnlyTool.getStore();
    if (scope && method !== 'GET' && !(method === 'POST' && OPNSenseAPIClient.isPostRead(p))) {
      throw new Error(`${scope.tool} only reads, so it may not send ${method} ${p}`);
    }
    const isRead = method === 'GET' || OPNSenseAPIClient.isPostRead(p);
    if (opts.dryRun && !isRead) return { result: 'dry-run', dryRun: true };
    const v = key ? routes[key] : undefined;
    return typeof v === 'function' ? (v as any)(body) : v;
  };
  return {
    calls,
    get: jest.fn(async (p: string) => answer('GET', p)),
    getEitherSpelling: jest.fn(async (p: string) => answer('GET', p)),
    post: jest.fn(async (p: string, b: any) => answer('POST', p, b)),
    search: jest.fn(async (p: string, b: any) => answer('GET', p, b)),
  };
}
