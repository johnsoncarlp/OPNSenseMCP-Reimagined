// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// From 26.1.11 the source NAT API lists manual rules only in hybrid and
// advanced mode. When the config backup cannot be read either, the tools say so (#187).
import { describe, it, expect } from '@jest/globals';
import nat from '../../../src/features/nat.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const UUID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const XML = `<opnsense><OPNsense><Firewall><Filter><snatrules><rule uuid="${UUID}"><enabled>1</enabled>` +
  '<interface>wan</interface><source_net>192.0.2.0/24</source_net><description>my rule</description></rule>' +
  '</snatrules></Filter></Firewall></OPNsense></opnsense>';

function firewall(mode: string, canReadConfig: boolean) {
  return featureHarness(nat, {
    api: {
      'GET /firewall/source_nat/get': { filter: { general: { snat_mode: { [mode]: { selected: 1 } } } } },
      'POST /firewall/source_nat/search_rule': { rows: [] },
      'POST /firewall/d_nat/search_rule': { rows: [] },
      'POST /firewall/one_to_one/search_rule': { rows: [] },
      'POST /firewall/npt/search_rule': { rows: [] },
      [`POST /firewall/source_nat/del_rule/${UUID}`]: { result: 'deleted' },
      'POST /firewall/source_nat/apply': { status: 'OK' },
      'GET /core/backup/download/this': Buffer.from(XML),
    },
    ...(canReadConfig ? {} : { allowed: /^\/firewall\// }),
  });
}

const PRIVILEGE = /could not be listed[\s\S]*"Diagnostics: Configuration History"/;
const all = async (fw: ReturnType<typeof firewall>, tool: string) =>
  (await fw.call(tool)).content.map(c => (c.type === 'text' ? c.text : '')).join('\n');

describe.each(['automatic', 'disabled'])('manual outbound rules hidden in %s mode, config not readable', mode => {
  it('nat_list_outbound still answers the list, with a note', async () => {
    const { content } = await firewall(mode, false).call('nat_list_outbound');
    expect(JSON.parse((content[0] as any).text)).toEqual([]);
    expect((content[1] as any).text).toMatch(PRIVILEGE);
    expect((content[1] as any).text).toContain(`mode is ${mode}`);
  });
  it('nat_analyze_config reports it as an issue', async () => {
    const text = await all(firewall(mode, false), 'nat_analyze_config');
    expect(text).toMatch(PRIVILEGE);
    expect(text).not.toContain('No issues detected');
  });
  it('nat_delete_outbound_rule by description says why, and asks for the uuid', async () => {
    const fw = firewall(mode, false);
    const text = await fw.text('nat_delete_outbound_rule', { description: 'my rule' });
    expect(text).toMatch(PRIVILEGE);
    expect(text).toMatch(/uuid/);
    expect(text).not.toContain('No outbound NAT rules described');
    expect(fw.requests.some(r => r.path.includes('/del_rule/'))).toBe(false);
  });
  it('deleting by uuid still works', async () => {
    expect(await firewall(mode, false).text('nat_delete_outbound_rule', { uuid: UUID })).toContain('Deleted');
  });
});

describe('no note when nothing is missing', () => {
  it.each([['hybrid', false], ['advanced', false], ['automatic', true], ['disabled', true]] as const)(
    '%s mode, config readable: %s', async (mode, readable) => {
      const fw = firewall(mode, readable);
      expect((await fw.call('nat_list_outbound')).content).toHaveLength(1);
      expect(await all(fw, 'nat_analyze_config')).not.toContain('could not be listed');
      if (!readable) expect(await fw.text('nat_delete_outbound_rule', { description: 'my rule' })).toContain('No outbound NAT rules described');
    });
});
