// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { InterfaceGroupResource } from '../../../src/resources/firewall/interface-group.js';

const rows = [
  { uuid: 'enc0', ifname: 'enc0', members: '', nogroup: '', sequence: '10', descr: 'IPsec encapsulation' },
  { uuid: '88d1dbff-05c9-402d-8120-8e27af343c68', ifname: 'trust_iot', members: 'opt3,opt6,opt7',
    '%members': 'IoT, HomeassistantLAN, Cameras', nogroup: '0', sequence: '0', descr: '' },
  { uuid: '06eb31d6-d48d-463e-858b-fd1d6447e355', ifname: 'quiet', members: 'opt10', nogroup: '1', sequence: '0', descr: 'x' },
];

describe('InterfaceGroupResource', () => {
  it('posts an unpaged search and maps members to their descriptions', async () => {
    const client = { get search() { return this.post; }, post: jest.fn(async () => ({ rows })) };
    const groups = await new InterfaceGroupResource(client as any).list('iot');
    expect(client.post).toHaveBeenCalledWith('/firewall/group/searchItem', { current: 1, rowCount: -1, searchPhrase: 'iot' });
    expect(groups[1]).toEqual({
      name: 'trust_iot',
      members: [{ id: 'opt3', name: 'IoT' }, { id: 'opt6', name: 'HomeassistantLAN' }, { id: 'opt7', name: 'Cameras' }],
      description: '', builtin: false, hiddenFromRules: false, sequence: 0,
      uuid: '88d1dbff-05c9-402d-8120-8e27af343c68',
    });
  });

  it('marks system groups as builtin and falls back to ids without descriptions', async () => {
    const client = { get search() { return this.post; }, post: jest.fn(async () => ({ rows })) };
    const [enc0, , quiet] = await new InterfaceGroupResource(client as any).list();
    expect(enc0).toMatchObject({ name: 'enc0', builtin: true, members: [], uuid: undefined });
    expect(quiet).toMatchObject({ hiddenFromRules: true, members: [{ id: 'opt10', name: 'opt10' }] });
  });
});
