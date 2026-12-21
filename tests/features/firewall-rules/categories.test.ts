// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Firewall categories and the CSV export (#39).
import { describe, it, expect } from '@jest/globals';
import rules from '../../../src/features/firewall-rules.js';
import { featureHarness, type HarnessOptions } from '../../helpers/feature-harness.js';
import { fakeRules, id } from '../../helpers/fake-rules.js';

const harness = (opts: HarnessOptions = {}) => featureHarness(rules, { ...opts, api: {
  'POST /firewall/category/search_item': { rows: [
    { uuid: id(1), name: 'web', auto: '0', color: '2e7d32' }, { uuid: id(2), name: 'temporary', auto: '1', color: '' },
  ] },
  'POST /firewall/category/add_item': (b: any) => b.category.name === 'web'
    ? { result: 'failed', validations: { 'category.name': 'A category with this name already exists.' } } : { result: 'saved', uuid: id(3) },
  [`POST /firewall/category/del_item/${id(1)}`]: { result: 'deleted' },
  'GET /firewall/filter/get': { filter: { rules: { rule: { [id(7)]: { description: 'other', categories: { [id(1)]: { value: 'web', selected: 0 } } } } } } },
  ...opts.api,
} });

describe('firewall categories', () => {
  it('refuses to delete one a rule still uses, which 25.1 itself allows', async () => {
    const fw = harness({ api: { 'GET /firewall/filter/get': { filter: { rules: { rule: {
      [id(7)]: { description: 'Allow web', categories: { [id(1)]: { value: 'web', selected: 1 } } },
      [id(8)]: { description: '', categories: { [id(1)]: { value: 'web', selected: 1 }, [id(2)]: { value: 'temporary', selected: 0 } } },
    } } } } } });
    expect(await fw.text('delete_firewall_category', { category: 'web' })).toMatch(new RegExp(`still used by 2 rules: Allow web, ${id(8)}`));
    expect(fw.requests.some(r => r.path.includes('del_item'))).toBe(false);
  });

  it('lists them', async () => {
    expect(JSON.parse(await harness().text('list_firewall_categories'))).toEqual({ categories: [
      { uuid: id(1), name: 'web', color: '2e7d32', automatic: false }, { uuid: id(2), name: 'temporary', color: '', automatic: true },
    ] });
  });

  it('reports an answer without a list instead of "no categories"', async () => {
    const fw = harness({ api: { 'POST /firewall/category/search_item': {} } });
    expect((await fw.text('list_firewall_categories'))).toMatch(/did not return a list/);
  });

  it('creates one, with the colour as OPNsense wants it', async () => {
    const fw = harness();
    expect(await fw.text('create_firewall_category', { name: ' guests ', color: '#2E7D32' })).toContain(id(3));
    expect(fw.requests[0].body).toEqual({ category: { name: 'guests', color: '2e7d32', auto: '0' } });
  });

  it.each([[{ name: 'a,b' }, /comma/], [{ name: 'x', color: 'green' }, /6 hex digits/]])('refuses %j and sends nothing', async (args, message) => {
    const fw = harness();
    expect(await fw.text('create_firewall_category', args)).toMatch(message);
    expect(fw.requests).toEqual([]);
  });

  it('passes on why OPNsense refused a name', async () => {
    expect(await harness().text('create_firewall_category', { name: 'web' })).toMatch(/already exists/);
  });

  it('deletes by name or UUID, and only an exact match', async () => {
    for (const category of ['web', id(1)]) expect(await harness().text('delete_firewall_category', { category })).toContain('Deleted firewall category "web"');
    const fw = harness();
    expect(await fw.text('delete_firewall_category', { category: 'we' })).toMatch(/There is no category "we"\. Categories: web, temporary/);
    expect(fw.requests.map(r => r.path)).toEqual(['/firewall/category/search_item']);
  });
});

describe('list_firewall_rules', () => {
  it('shows every interface and the names of the categories', async () => {
    const store = fakeRules([[1, 'lan,opt1', 10], [2, 'wan', 20]]);
    store.rules[id(1)].categories = `${id(901)},${id(902)}`;
    const list = JSON.parse(await featureHarness(rules, { api: store.api }).text('list_firewall_rules'));
    expect(list.map((r: any) => [r.interface, r.category])).toEqual([['lan,opt1', 'web,temporary'], ['wan', '']]);
  });
});

describe('export_firewall_rules', () => {
  it('returns the CSV as OPNsense writes it', async () => {
    const csv = '@uuid;enabled;description\n1;1;"allow; web"\n';
    expect(await harness({ api: { 'GET /firewall/filter/download_rules': csv } }).text('export_firewall_rules')).toBe(csv);
  });

  it('says so when there are no rules, and does not take another answer for a file', async () => {
    expect(await harness({ api: { 'GET /firewall/filter/download_rules': '' } }).text('export_firewall_rules')).toMatch(/no stored rules/);
    expect(await harness({ api: { 'GET /firewall/filter/download_rules': { status: 'x' } } }).text('export_firewall_rules')).toMatch(/did not return a CSV/);
  });
});
