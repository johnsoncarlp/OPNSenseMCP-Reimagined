// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import system from '../../../src/features/system.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const json = async (fw: ReturnType<typeof featureHarness>, tool: string, args = {}) => JSON.parse(await fw.text(tool, args));

const dashboard = {
  'GET /diagnostics/system/system_information': { name: 'fw.example.net', versions: ['OPNsense 26.7.11-amd64'] },
  'GET /diagnostics/system/system_time': { uptime: '3 days, 01:02:03', loadavg: '0.29, 0.10, 0.04' },
  'GET /diagnostics/system/system_resources': { memory: { total: '2097152000', used: 524288000 } },
  'GET /diagnostics/system/system_disk': { devices: [{ device: '/dev/x', type: 'ufs', blocks: '7.47G', used: '2.48G', available: '4.39G', used_pct: 36, mountpoint: '/' }] },
  'GET /diagnostics/system/system_swap': { swap: [{ device: '/dev/x', total: '8388608', used: '2048' }] },
  'GET /diagnostics/system/system_mbuf': { 'mbuf-statistics': { 'mbuf-current': 1, 'mbuf-total': 2, 'cluster-current': 3, 'cluster-max': 4 } },
};

describe('get_system_status', () => {
  it('reports what it can read and names the rest', async () => {
    const fw = featureHarness(system, { api: { ...dashboard, 'GET /core/system/status': {
      metadata: { system: { status: 0 } },
      subsystems: { disk: { status: 'WARNING', statusCode: 0, title: 'Disk space', message: 'Nearly full' }, crash: { status: 'OK', statusCode: 2, message: '' } },
    } } });
    const r = await json(fw, 'get_system_status');
    expect(r).toMatchObject({
      name: 'fw.example.net', swap: [{ device: '/dev/x', totalMB: 8192, usedMB: 2 }], memory: { totalMB: 2000, usedMB: 500, usedPercent: 25 }, disks: [{ mount: '/', usedPercent: 36 }],
      alerts: [{ name: 'disk', status: 'WARNING', title: 'Disk space', message: 'Nearly full' }],
    });
    expect(Object.keys(r.unavailable)).toEqual(['temperature']);
  });

  it('uses the spelling 25.1 grants', async () => {
    const fw = featureHarness(system, { allowed: /systemDisk$/, api: { 'GET /diagnostics/system/systemDisk': dashboard['GET /diagnostics/system/system_disk'] } });
    const r = await json(fw, 'get_system_status');
    expect(r.disks).toHaveLength(1);
    expect(r.unavailable.alerts).toMatch(/Forbidden/);
  });

  it('fails when nothing can be read', async () => {
    expect(await featureHarness(system, { allowed: /^$/ }).text('get_system_status')).toMatch(/Forbidden/);
  });
});

it('get_top_processes leaves out the idle threads', async () => {
  const p = (COMMAND: string) => ({ PID: '1', USERNAME: 'root', WCPU: '1.0%', RES: '1M', STATE: 'RUN', TIME: '0:01', COMMAND });
  const fw = featureHarness(system, { api: { 'GET /diagnostics/activity/get_activity': { headers: ['CPU: 1% user '], details: [p('[idle{idle: cpu0}]'), p('unbound'), p('php')] } } });
  expect(await json(fw, 'get_top_processes', { limit: 1 })).toEqual({
    summary: ['CPU: 1% user'], processes: [{ pid: '1', user: 'root', cpu: '1.0%', memory: '1M', state: 'RUN', time: '0:01', command: 'unbound' }],
  });
});

describe('get_system_health', () => {
  // One reading of the clock: OPNsense gives every series the same timestamps.
  const now = Date.now();
  const at = (minutesAgo: number) => now - minutesAgo * 60_000;
  it('lists the reports, both shapes of the answer', async () => {
    const fw = featureHarness(system, { api: { 'GET /diagnostics/systemhealth/get_rrd_list': { data: { system: ['processor', 'memory'], traffic: { 0: 'lan' } } } } });
    expect((await json(fw, 'get_system_health')).reports).toEqual({ system: ['processor-system', 'memory-system'], traffic: ['lan-traffic'] });
    const off = featureHarness(system, { api: { 'GET /diagnostics/systemhealth/get_rrd_list': { data: [] } } });
    expect((await json(off, 'get_system_health')).note).toMatch(/is off/);
  });

  it.each([[2, 0], [20, 0], [24, 1], [61, 2], [2000, 3], [99999, 3]])('%s hours read archive %s', async (hours, detail) => {
    const fw = featureHarness(system, { api: { [`GET /diagnostics/systemhealth/get_system_health/processor-system/${detail}`]: { title: 'CPU', set: { step_size: [60, 300, 3600, 86400][detail], data: [] } } } });
    expect((await json(fw, 'get_system_health', { report: 'processor-system', hours })).title).toBe('CPU');
  });

  it('summarises the period asked for and leaves out gaps', async () => {
    const values = [[at(180), 999], [at(50), 10], [at(40), null], [at(30), 30], [at(20), 20]];
    const fw = featureHarness(system, { api: { 'GET /diagnostics/systemhealth/get_system_health/processor-system/0': { title: 'CPU', set: { step_size: 60, data: [{ key: 'user', values }] } } } });
    const [s] = (await json(fw, 'get_system_health', { report: 'processor-system', hours: 1 })).series;
    expect(s).toMatchObject({ key: 'user', latest: 20, min: 10, avg: 20, max: 30 });
    expect(s.points).toHaveLength(3);
  });

  it('finds the data on 25.1, which has one argument more', async () => {
    const answer = (step_size: number, data: unknown[]) => ({ title: 'CPU', set: { step_size, data } });
    const fw = featureHarness(system, { allowed: /getSystemHealth/, api: {
      'GET /diagnostics/systemhealth/getSystemHealth/processor-system/1': answer(0, []),
      'GET /diagnostics/systemhealth/getSystemHealth/processor-system/0/1': answer(300, [{ key: 'user', values: [[at(5), 7]] }]),
      'GET /diagnostics/systemhealth/getSystemHealth/processor-system/2': answer(0, []),
      'GET /diagnostics/systemhealth/getSystemHealth/processor-system/0/2': answer(60, []),
    } });
    expect(await json(fw, 'get_system_health', { report: 'processor-system' })).toMatchObject({ stepSeconds: 300, series: [{ key: 'user', latest: 7 }] });
    expect(await fw.text('get_system_health', { report: 'processor-system', hours: 100 })).toMatch(/no data set/);
  });

  it('before 26.1.9 a gap is 0: left out of system reports, noted for the others', async () => {
    const data = [{ key: 'a', values: [[at(50), 0], [at(40), 10], [at(30), 0]] }, { key: 'b', values: [[at(50), 0], [at(40), 0], [at(30), 5]] }];
    const answer = { title: 'x', set: { step_size: 60, data } };
    const fw = featureHarness(system, { api: { 'GET /diagnostics/systemhealth/get_system_health/processor-system/0': answer, 'GET /diagnostics/systemhealth/get_system_health/lan-traffic/0': answer } });
    const cpu = await json(fw, 'get_system_health', { report: 'processor-system', hours: 1 });
    expect(cpu.series[0]).toMatchObject({ avg: 5, points: [[expect.any(String), 10], [expect.any(String), 0]] });
    expect(cpu.note).toBeUndefined();
    const lan = await json(fw, 'get_system_health', { report: 'lan-traffic', hours: 1 });
    expect(lan.series[0].points).toHaveLength(3);
    expect(lan.note).toMatch(/Before OPNsense 26\.1\.9/);
  });

  it('never returns more than 48 points', async () => {
    const values = Array.from({ length: 1000 }, (_, i) => [at(1000 - i), 5]);
    const fw = featureHarness(system, { api: { 'GET /diagnostics/systemhealth/get_system_health/processor-system/0': { title: 'CPU', set: { step_size: 60, data: [{ key: 'user', values }] } } } });
    const [s] = (await json(fw, 'get_system_health', { report: 'processor-system', hours: 20 })).series;
    expect(s.points.length).toBeLessThanOrEqual(48);
    expect(s.avg).toBe(5);
  });

  it('refuses a name that is not one, and an unknown report', async () => {
    const fw = featureHarness(system, { api: { 'GET /diagnostics/systemhealth/get_system_health/nope/1': { title: 'error', set: [] } } });
    expect(await fw.text('get_system_health', { report: '../x' })).toMatch(/not a report name/);
    expect(await fw.text('get_system_health', { report: 'nope' })).toMatch(/No health report "nope"/);
  });
});

it('list_services filters on running, in read-only mode too', async () => {
  const rows = [{ id: 'unbound', description: 'Unbound DNS', running: 1, locked: 0 }, { id: 'openvpn/1', description: 'OpenVPN', running: 0, locked: 0 }];
  const fw = featureHarness(system, { readOnly: true, api: { 'GET /core/service/search': { rows } } });
  expect(await json(fw, 'list_services')).toHaveLength(2);
  expect(await json(fw, 'list_services', { running: false })).toEqual([{ id: 'openvpn/1', description: 'OpenVPN', running: false, locked: false }]);
});
