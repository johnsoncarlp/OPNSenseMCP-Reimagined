// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// macro_export and macro_import called methods MacroStorage never had,
// hidden from tsc by an `as any` cast, so they failed on every call. They
// were removed; keep the macro handlers type-checked and the tools gone.
import { describe, it, expect } from '@jest/globals';
import fs from 'fs';
import path from 'path';
import { TOOL_WRITES } from '../../../src/features/index.js';

const source = fs.readFileSync(path.join(process.cwd(), 'src/features/macro.ts'), 'utf8');

describe('macro tools', () => {
  it('does not reach into the macro recorder through an any cast', () => {
    expect(source).not.toMatch(/macroRecorder\s+as\s+any/);
  });

  it('no longer advertises macro_export or macro_import', () => {
    expect(source).not.toMatch(/'macro_(export|import)'/);
    expect(Object.keys(TOOL_WRITES)).not.toEqual(expect.arrayContaining(['macro_export']));
    expect(Object.keys(TOOL_WRITES)).not.toEqual(expect.arrayContaining(['macro_import']));
  });
});
