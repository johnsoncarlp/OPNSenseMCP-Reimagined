// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { PacketCaptureResource } from '../../src/resources/diagnostics/packet-capture.js';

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
