// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Imported first by index.ts: the settings file is read before any other
// module reads the settings (#239). A bad file stops the server with the
// reason, never a value from it.
import { loadConfigFile } from './utils/config-file.js';

try {
  loadConfigFile();
} catch (e) {
  console.error(`[OPNSense MCP] ${(e as Error).message}`);
  process.exit(1);
}
