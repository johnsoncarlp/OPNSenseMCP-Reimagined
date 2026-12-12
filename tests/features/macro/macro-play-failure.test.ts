// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// macro_play must not answer "completed" when a call inside the macro
// failed: it names the failed steps and flags the result as an error (#122).
import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import { promises as fs } from 'fs';
import os from 'os';
import path from 'path';
import { MacroRecorder } from '../../../src/macro/recorder.js';
import { TOOLS_BY_NAME } from '../../../src/features/index.js';

let dir: string;
let client: any;
let recorder: MacroRecorder;

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'macro-play-'));
  client = { get: jest.fn(async () => ({})), post: jest.fn(async () => ({ result: 'saved' })), put: jest.fn(), delete: jest.fn() };
  recorder = new MacroRecorder(client, dir);
});

afterEach(() => fs.rm(dir, { recursive: true, force: true }));

async function play(paths: string[], args: Record<string, unknown> = {}): Promise<{ isError?: boolean; text: string }> {
  recorder.startRecording('m', 'test');
  for (const p of paths) recorder.recordAPICall({ method: 'POST', path: p, payload: { a: 1 } });
  const recording = recorder.stopRecording()!;
  await recorder.saveMacro(recording);
  const ctx: any = { ensureInitialized: async () => {}, resourcesOf: () => ({}), macroRecorder: recorder };
  const r: any = await TOOLS_BY_NAME.get('macro_play')!.handler(ctx, { id: recording.id, ...args });
  return { isError: r.isError, text: r.content[0].text };
}

const failOn = (bad: string) => client.post.mockImplementation(async (p: string) => {
  if (p === bad) throw new Error('name already in use');
  return { result: 'saved' };
});

describe('macro_play result', () => {
  it('says completed when every call worked', async () => {
    const r = await play(['/x/one', '/x/two']);
    expect(r.isError).toBeFalsy();
    expect(r.text).toMatch(/^Macro playback completed:/);
    expect(r.text).not.toMatch(/"error"/);
  });

  it('reports failure, the failing step and its error, and that the others ran', async () => {
    failOn('/x/two');
    const r = await play(['/x/one', '/x/two', '/x/three']);
    expect(r.isError).toBe(true);
    expect(r.text).toMatch(/^Macro playback failed: 1 of 3 calls failed/);
    expect(r.text).toMatch(/step 2 \(POST \/x\/two\): name already in use/);
    expect(r.text).not.toMatch(/completed/);
    expect(client.post).toHaveBeenCalledTimes(3);   // unchanged: a failure does not stop playback
    const steps = JSON.parse(r.text.slice(r.text.indexOf('\n[') + 1));
    expect(steps.map((s: any) => s.success)).toEqual([true, false, true]);
    expect(steps[1].error).toBe('name already in use');
  });

  it('keeps the dry-run wording', async () => {
    const r = await play(['/x/one'], { dryRun: true });
    expect(r.text).toMatch(/^Macro playback \(dry run\) completed:/);
    expect(client.post).not.toHaveBeenCalled();
  });
});
