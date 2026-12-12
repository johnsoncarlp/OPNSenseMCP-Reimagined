// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// How "this endpoint does not exist" is recognised across OPNsense releases.
import { describe, it, expect } from '@jest/globals';
import { isMissingEndpoint } from '../../src/api/client.js';

describe('isMissingEndpoint', () => {
  it('is a 404 (25.x and later)', () => {
    expect(isMissingEndpoint({ status: 404 })).toBe(true);
  });
  it('is a 400 "controller/action ... not found" (24.x, seen on 24.1)', () => {
    expect(isMissingEndpoint({ status: 400, data: { message: 'controller OPNsense\\Firewall\\Api\\DNatController not found', status: 400 } })).toBe(true);
    expect(isMissingEndpoint({ status: 400, data: { message: 'action fooAction not found' } })).toBe(true);
  });
  it('is not any other 400, or a success', () => {
    expect(isMissingEndpoint({ status: 400, data: { message: 'rule.target: A value is required.' } })).toBe(false);
    expect(isMissingEndpoint({ status: 400 })).toBe(false);
    expect(isMissingEndpoint({ status: 200, data: { message: 'controller x not found' } })).toBe(false);
  });
});
