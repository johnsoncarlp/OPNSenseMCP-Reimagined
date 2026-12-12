// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// getBinary must not hand back an HTTP error body as if it were the file,
// and a capture download must be a zip.
import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';

const mockAxiosInstance = {
  get: jest.fn(),
  post: jest.fn(),
  interceptors: { request: { use: jest.fn() }, response: { use: jest.fn() } },
};
jest.unstable_mockModule('axios', () => ({ default: { create: jest.fn(() => mockAxiosInstance) } }));

const { OPNSenseAPIClient, OPNSenseAPIError } = await import('../../src/api/client.js');
const { PacketCaptureResource } = await import('../../src/resources/diagnostics/packet-capture.js');

const JOB = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';
const answer = (status: number, body: string | Buffer) =>
  ({ status, statusText: status === 200 ? 'OK' : 'Not Found', headers: {}, data: Buffer.from(body) });

let dir: string;
let client: InstanceType<typeof OPNSenseAPIClient>;

beforeEach(() => {
  jest.clearAllMocks();
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'get-binary-'));
  client = new OPNSenseAPIClient({ host: 'https://192.0.2.1', apiKey: 'k', apiSecret: 's' });
});
afterEach(() => { fs.rmSync(dir, { recursive: true, force: true }); });

describe('OPNSenseAPIClient.getBinary', () => {
  it('returns the body of a 2xx answer', async () => {
    mockAxiosInstance.get.mockResolvedValue(answer(200, 'PK\x03\x04data') as never);
    expect((await client.getBinary('/x')).toString()).toBe('PK\x03\x04data');
  });

  it('throws OPNSenseAPIError with the status on a non-2xx answer', async () => {
    mockAxiosInstance.get.mockResolvedValue(answer(404, JSON.stringify({ message: 'job not found' })) as never);
    const error = await client.getBinary('/diagnostics/packet_capture/download/x').catch(e => e);
    expect(error).toBeInstanceOf(OPNSenseAPIError);
    expect(error.statusCode).toBe(404);
    expect(error.message).toMatch(/HTTP 404/);
  });
});

describe('PacketCaptureResource.download', () => {
  // Captures are saved by file name in CAPTURE_PATH; point it at the temp dir.
  const ORIGINAL_CAPTURE_PATH = process.env.CAPTURE_PATH;
  beforeEach(() => { process.env.CAPTURE_PATH = dir; });
  afterEach(() => {
    if (ORIGINAL_CAPTURE_PATH === undefined) delete process.env.CAPTURE_PATH;
    else process.env.CAPTURE_PATH = ORIGINAL_CAPTURE_PATH;
  });

  it('writes nothing when the capture is gone (404)', async () => {
    mockAxiosInstance.get.mockResolvedValue(answer(404, JSON.stringify({ message: 'job not found' })) as never);
    const dest = path.join(dir, 'capture.zip');
    await expect(new PacketCaptureResource(client).download(JOB, 'capture.zip')).rejects.toThrow(/404/);
    expect(fs.existsSync(dest)).toBe(false);
  });

  it('refuses a 200 answer that is not a zip', async () => {
    mockAxiosInstance.get.mockResolvedValue(answer(200, '{"status":"failed"}') as never);
    const dest = path.join(dir, 'capture.zip');
    await expect(new PacketCaptureResource(client).download(JOB, 'capture.zip')).rejects.toThrow(/not return a zip/);
    expect(fs.existsSync(dest)).toBe(false);
  });

  it('saves a zip', async () => {
    mockAxiosInstance.get.mockResolvedValue(answer(200, 'PK\x03\x04data') as never);
    const dest = path.join(dir, 'capture.zip');
    expect(await new PacketCaptureResource(client).download(JOB, 'capture.zip')).toBe(dest);
    expect(fs.readFileSync(dest).subarray(0, 2).toString()).toBe('PK');
  });
});
