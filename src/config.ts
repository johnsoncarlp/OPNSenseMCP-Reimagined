// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Connection settings and safety mode, shared by the server's start-up
// (src/index.ts) and the `configure` tool (src/features/server.ts).
import { z } from 'zod';

// Configuration schema
export const ConfigSchema = z.object({
  host: z.string().url(),
  apiKey: z.string().min(1),
  apiSecret: z.string().min(1),
  verifySsl: z.boolean().default(true),
  clientCertPath: z.string().optional(),
  clientKeyPath: z.string().optional(),
  clientCertPfxPath: z.string().optional(),
  clientCertPassphrase: z.string().optional(),
  caPath: z.string().optional(),
  dryRun: z.boolean().default(false),
  readOnly: z.boolean().default(false)
});

/**
 * Safety mode is an operator-controlled setting, not something the model
 * can grant itself. It is always sourced from the environment and applied
 * *after* parsing any client-supplied `configure` args, so a tool call can
 * never widen access beyond what OPNSENSE_DRY_RUN / OPNSENSE_READ_ONLY allow.
 */
export function getSafetyConfig(): { dryRun: boolean; readOnly: boolean } {
  return {
    dryRun: process.env.OPNSENSE_DRY_RUN === 'true',
    readOnly: process.env.OPNSENSE_READ_ONLY === 'true'
  };
}

/** `host` as a URL: https:// is assumed when it names no scheme. */
export function formatHostUrl(host: string): string {
  return host.startsWith('http://') || host.startsWith('https://') ? host : `https://${host}`;
}
