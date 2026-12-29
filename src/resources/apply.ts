// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { isDryRunResponse } from '../api/client.js';

/**
 * Check the answer of an apply request (`.../reconfigure`, `unbound/service/dnsbl`).
 * OPNsense answers HTTP 200 also when applying failed, and says so only in
 * `status`: 'ok' in several spellings, or anything else, from 26.7 on with a
 * `status_msg` (#262).
 */
export function assertApplied(answer: any, what: string): void {
  if (isDryRunResponse(answer)) return;
  const status = String(answer?.status ?? '').trim();
  if (status.toLowerCase() === 'ok') return;
  const detail = String(answer?.status_msg ?? '').trim() || status || JSON.stringify(answer ?? null);
  throw new Error(`${what} is saved, but OPNsense did not apply it: ${detail}`);
}
