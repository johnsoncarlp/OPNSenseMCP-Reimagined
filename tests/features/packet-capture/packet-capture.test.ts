// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { PacketCaptureResource } from '../../../src/resources/diagnostics/packet-capture.js';
import packetCapture from '../../../src/features/packet-capture.js';
import { featureHarness } from '../../helpers/feature-harness.js';

jest.useFakeTimers({ advanceTimers: 2000 });

const JOB = '0b1c2d3e-0000-4000-8000-000000000001';
const options = { packetcapture: { settings: { interface: {
  igc0: { value: 'igc0 [PrimaryWAN]' }, 'vlan0.200': { value: 'vlan0.200 [IoT]' }, igc2: { value: 'igc2' },
} } } };

function client() {
  const posts: [string, any][] = [];
  return {
    posts,
    get: jest.fn(async (p: string) => p.endsWith('/get') ? options : {
      status: 'ok', interfaces: { igc0: { name: 'PrimaryWAN', rows: [
        { timestamp: '2026-01-01T00:00:02', esrc: 'aa', edst: 'bb', raw: 'IPv4, reply' },
        { timestamp: '2026-01-01T00:00:01', esrc: 'bb', edst: 'aa', raw: 'IPv4, request' },
      ] } } }),
    get search() { return this.post; },
    post: jest.fn(async (p: string, body: any) => {
      posts.push([p, body]);
      if (p.endsWith('/set')) return { result: 'ok', uuid: JOB };
      if (p.includes('/start/')) return { status: 'ok' };
      if (p.endsWith('/search_jobs')) return { rows: [{ id: JOB, status: 'stopped' }] };
      return { status: 'ok' };
    }),
  };
}

describe('PacketCaptureResource', () => {
  it('maps interface names, identifiers and devices to capture devices', async () => {
    const c = client();
    const pc = new PacketCaptureResource(c as any, async n => (n === 'opt3' ? 'vlan0.200' : null));
    await pc.start({ interfaces: ['primarywan', 'opt3', 'igc2'], host: '192.0.2.5', port: 53 });
    expect(c.posts[0][1].packetcapture.settings).toMatchObject({ interface: 'igc0,vlan0.200,igc2', host: '192.0.2.5', port: '53', fam: 'any' });
    await expect(pc.start({ interfaces: ['nope'] })).rejects.toThrow(/Unknown interface "nope".*igc0 \[PrimaryWAN\]/);
  });

  it('one-shot capture stops, returns packets in time order, and deletes the job', async () => {
    const c = client();
    const res = await new PacketCaptureResource(c as any).capture({ interfaces: ['igc0'], seconds: 5 });
    expect(res.packets.map(p => p.summary)).toEqual(['IPv4, request', 'IPv4, reply']);
    expect(res.jobId).toBeUndefined();
    const paths = c.posts.map(p => p[0]);
    expect(paths).toContain(`/diagnostics/packet_capture/stop/${JOB}`);
    expect(paths).toContain(`/diagnostics/packet_capture/remove/${JOB}`);
  });

  it('rejects job ids that are not UUIDs (no path injection)', async () => {
    const pc = new PacketCaptureResource(client() as any);
    await expect(pc.stop('../core/firmware/upgrade')).rejects.toThrow(/Not a capture job id/);
  });
});

describe('download_packet_capture stays in the captures directory', () => {
  let root: string;
  let victim: string;
  const ORIGINAL = process.env.CAPTURE_PATH;
  const CWD = process.cwd();
  const zip = Buffer.from('PK\x03\x04zip');
  const pc = () => new PacketCaptureResource({ ...client(), getBinary: jest.fn(async () => zip) } as any);

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'capture-test-'));
    process.env.CAPTURE_PATH = path.join(root, 'captures');
    victim = path.join(root, '.bashrc');
    fs.writeFileSync(victim, 'keep me');
    // Relative names resolve under root/work, so '../.bashrc' aims at victim.
    fs.mkdirSync(path.join(root, 'work'));
    process.chdir(path.join(root, 'work'));
  });
  afterEach(() => {
    process.chdir(CWD);
    if (ORIGINAL === undefined) delete process.env.CAPTURE_PATH; else process.env.CAPTURE_PATH = ORIGINAL;
    fs.rmSync(root, { recursive: true, force: true });
  });

  it.each([
    (r: string) => path.join(r, '.bashrc'),
    () => '../.bashrc',
    () => 'sub/x.zip',
    () => '.hidden.zip',
  ])('refuses a destination outside the directory (%#) and leaves other files alone', async (dest) => {
    await expect(pc().download(JOB, dest(root))).rejects.toThrow(/plain file name/);
    expect(fs.readFileSync(victim, 'utf8')).toBe('keep me');
  });

  it('saves into the captures directory, owner-only', async () => {
    const file = await pc().download(JOB, 'wan-issue');
    expect(file).toBe(path.join(root, 'captures', 'wan-issue.zip'));
    expect(fs.readFileSync(file)).toEqual(zip);
    if (process.platform !== 'win32') expect(fs.statSync(file).mode & 0o777).toBe(0o600);
  });

  it('never replaces an existing file', async () => {
    await pc().download(JOB, 'same.zip');
    await expect(pc().download(JOB, 'same.zip')).rejects.toThrow(/already exists/);
  });

  it('picks a name when none is given', async () => {
    const file = await pc().download(JOB);
    expect(path.dirname(file)).toBe(path.join(root, 'captures'));
    expect(path.basename(file)).toMatch(new RegExp(`^opnsense-capture-${JOB}-.*\\.zip$`));
  });
});

describe('packet capture answers (#264)', () => {
  it('reports a job that OPNsense does not know', async () => {
    const c = { ...client(), post: jest.fn(async () => ({ status: 'failed' })) };
    const pc = new PacketCaptureResource(c as any);
    await expect(pc.stop(JOB)).rejects.toThrow(/did not stop capture .*no such job/);
    await expect(pc.remove(JOB)).rejects.toThrow(/did not delete capture/);
  });

  it('leaves out the words host and net, which OPNsense adds itself', async () => {
    const c = client();
    await new PacketCaptureResource(c as any).start({ interfaces: ['igc0'], host: 'net 192.0.2.0/24 and not host 192.0.2.6' });
    expect(c.posts[0][1].packetcapture.settings.host).toBe('192.0.2.0/24 and not 192.0.2.6');
  });
});

describe('stop_packet_capture and delete_packet_capture dry-run answers', () => {
  const STOP = `POST /diagnostics/packet_capture/stop/${JOB}`;
  const REMOVE = `POST /diagnostics/packet_capture/remove/${JOB}`;

  it('still answers success when OPNsense answers status ok', async () => {
    const fw = featureHarness(packetCapture, { api: {
      [STOP]: { status: 'ok', stopped_processes: 1 },
      [REMOVE]: { status: 'ok', stopped_processes: 0 },
    } });
    expect(JSON.parse(await fw.text('stop_packet_capture', { jobId: JOB }))).toEqual({ stopped: JOB });
    expect(JSON.parse(await fw.text('delete_packet_capture', { jobId: JOB }))).toEqual({ deleted: JOB });
  });

  it('a dry-run stop and delete say nothing was sent instead of claiming success', async () => {
    const fw = featureHarness(packetCapture, { dryRun: true });
    expect(await fw.text('stop_packet_capture', { jobId: JOB })).toMatch(/DRY RUN: nothing was sent to the firewall.*stop_packet_capture/);
    expect(await fw.text('delete_packet_capture', { jobId: JOB })).toMatch(/DRY RUN: nothing was sent to the firewall.*delete_packet_capture/);
    expect(fw.requests).toEqual([]);
  });
});
