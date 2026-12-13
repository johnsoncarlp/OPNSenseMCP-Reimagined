// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { jest } from '@jest/globals';

/** Mock client: answers by path prefix, records every call. */
export function mock(routes: Record<string, unknown>, opts: { dryRun?: boolean } = {}) {
  const calls: [string, string, any][] = [];
  const answer = (method: string, p: string, body?: any) => {
    calls.push([method, p, body]);
    const key = Object.keys(routes).sort((a, b) => b.length - a.length).find(k => p.startsWith(k));
    const isRead = method === 'GET' || /search|list|find_references|interfaces_info/.test(p);
    if (opts.dryRun && !isRead) return { result: 'dry-run', dryRun: true };
    const v = key ? routes[key] : undefined;
    return typeof v === 'function' ? (v as any)(body) : v;
  };
  return {
    calls,
    get: jest.fn(async (p: string) => answer('GET', p)),
    getEitherSpelling: jest.fn(async (p: string) => answer('GET', p)),
    post: jest.fn(async (p: string, b: any) => answer('POST', p, b)),
  };
}
