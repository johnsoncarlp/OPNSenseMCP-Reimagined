// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Macro recordings are saved to disk and exposed as opnsense://macros, so
 * they must not keep secrets from payloads or responses, and their files
 * must be readable by the owner only. Uses a temp directory and a fake client.
 */
import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import { promises as fs } from 'fs';
import os from 'os';
import path from 'path';
import { MacroRecorder } from '../../../src/macro/recorder.js';

const PRIVKEY = 'cHJpdmF0ZS1rZXktZG8tbm90LWxlYWs=';
const PSK = 'cHNrLWRvLW5vdC1sZWFr';
const MAIL_PASSWORD = 'smtp-password-do-not-leak';

let dir: string;
let client: any;

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'macro-secrets-'));
  client = {
    get: jest.fn(async () => ({})),
    post: jest.fn(async () => ({ result: 'saved', uuid: '0b5c6f2e-1d1a-4c3e-9f00-0000000000aa' })),
    put: jest.fn(async () => ({})),
    delete: jest.fn(async () => ({})),
  };
});

afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

/** Record what the API client reports while get_wireguard_status and a Monit change run. */
async function recordSession(recorder: MacroRecorder) {
  recorder.startRecording('wg', 'wireguard status and a mail alert');
  recorder.recordAPICall({
    method: 'GET', path: '/wireguard/client/searchClient',
    response: {
      status: 200,
      data: { rows: [{ name: 'peer1', pubkey: 'pub', privkey: PRIVKEY, psk: PSK }] },
      headers: { 'set-cookie': 'PHPSESSID=abc' },
    },
  });
  recorder.recordAPICall({
    method: 'POST', path: '/monit/settings/set',
    payload: { monit: { general: { mailserver: '192.0.2.25', username: 'alerts', password: MAIL_PASSWORD } } },
    response: { status: 200, data: { result: 'saved', uuid: '0b5c6f2e-1d1a-4c3e-9f00-0000000000aa' } },
  });
  const recording = recorder.stopRecording()!;
  await recorder.saveMacro(recording);
  return recording;
}

describe('macro recordings keep no secrets', () => {
  it('drops GET bodies and redacts secret fields in payloads before saving', async () => {
    const recorder = new MacroRecorder(client, dir);
    const recording = await recordSession(recorder);

    const onDisk = await fs.readFile(path.join(dir, `${recording.id}.json`), 'utf8');
    for (const secret of [PRIVKEY, PSK, MAIL_PASSWORD, 'PHPSESSID']) {
      expect(onDisk).not.toContain(secret);
      expect(JSON.stringify(await recorder.listMacros())).not.toContain(secret);
    }
    // What playback and the analyzer need is still there.
    const post = recording.calls[1];
    expect(post.payload.monit.general.mailserver).toBe('192.0.2.25');
    expect(post.payload.monit.general.password).toBe('[REDACTED]');
    expect(post.response?.data.uuid).toBe('0b5c6f2e-1d1a-4c3e-9f00-0000000000aa');
  });

  it('redacts the private key of a HAProxy certificate import', async () => {
    const recorder = new MacroRecorder(client, dir);
    recorder.startRecording('cert', 'import a certificate');
    const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----';
    recorder.recordAPICall({
      method: 'POST', path: '/trust/cert/add',
      payload: { cert: { action: 'import', descr: 'web', crt_payload: '-----BEGIN CERTIFICATE-----x', prv_payload: pem } },
      response: { status: 200, data: { result: 'saved', uuid: '0b5c6f2e-1d1a-4c3e-9f00-0000000000bb' } },
    });
    const recording = recorder.stopRecording()!;
    await recorder.saveMacro(recording);

    const onDisk = await fs.readFile(path.join(dir, `${recording.id}.json`), 'utf8');
    expect(onDisk).not.toContain('BEGIN PRIVATE KEY');
    expect(onDisk).not.toContain('MIIEvQIBADANBgkqhkiG9w0BAQEFAASC');
  });

  it.each([
    'otp_seed', 'authkey', 'authKey', 'apiToken', 'accessKey', 'bindpw', 'auth_pass', 'pem', 'content',
    'pre-shared-key', 'statickey', 'prv_payload', 'Password', 'PSK', 'privkey', 'secret', 'community',
  ])('redacts a field named %s', async (field) => {
    const { redactSecrets } = await import('../../../src/macro/redact.js');
    expect(JSON.stringify(redactSecrets({ outer: { [field]: 'do-not-leak' } }))).not.toContain('do-not-leak');
  });

  it('writes the macro files and directory for the owner only', async () => {
    const storage = path.join(dir, 'macros');
    const recorder = new MacroRecorder(client, storage);
    const recording = await recordSession(recorder);

    if (process.platform === 'win32') return;
    expect((await fs.stat(storage)).mode & 0o777).toBe(0o700);
    expect((await fs.stat(path.join(storage, `${recording.id}.json`))).mode & 0o777).toBe(0o600);
    expect((await fs.stat(path.join(storage, 'index.json'))).mode & 0o777).toBe(0o600);
  });

  it('does not send a redacted placeholder on playback', async () => {
    const recorder = new MacroRecorder(client, dir);
    const recording = await recordSession(recorder);

    await expect(recorder.playMacro(recording.id, { stopOnError: true })).rejects.toThrow(/secret/);
    expect(client.post).not.toHaveBeenCalled();
  });
});
