// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import { execFileSync } from 'child_process';

describe('docs/TOOLS.md', () => {
  it('matches the tool definitions (run npm run docs:tools if this fails)', () => {
    const out = execFileSync('node_modules/.bin/tsx', ['scripts/docs/gen-tool-docs.ts', '--check'], { encoding: 'utf8' });
    expect(out).toMatch(/up to date/);
  }, 60000);
});
