// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// #82: an install from a release file resolves ranges afresh, and npm ignores a
// lock file there. Exact versions keep the server's own dependencies at the tested ones.
import { describe, it, expect } from '@jest/globals';
import fs from 'node:fs';

const pkg = JSON.parse(fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));

describe('package.json', () => {
  it('pins every dependency to one version', () => {
    const ranged = Object.entries(pkg.dependencies as Record<string, string>).filter(([, v]) => !/^\d+\.\d+\.\d+$/.test(v));
    expect(ranged).toEqual([]);
  });

  it('pins the versions bun.lock has', () => {
    const lock = fs.readFileSync(new URL('../../bun.lock', import.meta.url), 'utf8');
    for (const [name, version] of Object.entries(pkg.dependencies as Record<string, string>)) {
      expect(lock).toContain(`"${name}": ["${name}@${version}"`);
    }
  });
});
