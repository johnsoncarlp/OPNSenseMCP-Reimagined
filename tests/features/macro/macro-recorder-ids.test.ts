// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/** Macro recordings and their calls get random v4 UUIDs (node:crypto). */
import { describe, it, expect } from '@jest/globals';
import os from 'os';
import path from 'path';
import { MacroRecorder } from '../../../src/macro/recorder.js';

const V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

describe('MacroRecorder ids', () => {
  it('gives the recording and each call a distinct v4 UUID', () => {
    // Nothing is saved: the recording is never stopped.
    const recorder = new MacroRecorder({} as any, path.join(os.tmpdir(), 'opnsense-mcp-unused'));
    recorder.startRecording('ids', 'test');
    recorder.recordAPICall({ method: 'GET', path: '/core/firmware/status' });
    recorder.recordAPICall({ method: 'GET', path: '/core/firmware/info' });

    const rec = recorder.getCurrentRecording()!;
    const ids = [rec.id, ...rec.calls.map(c => c.id)];
    expect(ids.every(id => V4.test(id))).toBe(true);
    expect(new Set(ids).size).toBe(3);
  });
});
