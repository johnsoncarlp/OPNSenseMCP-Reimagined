// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * A yes/no tool argument as OPNsense's "1"/"0". Models send booleans as
 * often as the "1"/"0" strings the schemas ask for, so accept true/false,
 * "1"/"0", "true"/"false", "yes"/"no"; anything else gets the default.
 */
export function flag(value: unknown, fallback: '0' | '1'): '0' | '1' {
  if (value === true || value === 1) return '1';
  if (value === false || value === 0) return '0';
  const v = String(value ?? '').trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(v)) return '1';
  if (['0', 'false', 'no', 'off'].includes(v)) return '0';
  return fallback;
}
