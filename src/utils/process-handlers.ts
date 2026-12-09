// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { logger } from './logger.js';

/** An error as text with its stack; anything else as it is. */
function describe(value: unknown): unknown {
  return value instanceof Error ? (value.stack ?? `${value.name}: ${value.message}`) : value;
}

/**
 * Process-wide handlers for errors nothing else caught.
 *
 * - uncaughtException: log it and exit with status 1. After an exception
 *   escaped (e.g. from an ssh2 stream callback) the server's state, such as
 *   the SSH executor's connection flags, may be half-updated; serving on
 *   would fail later in confusing ways. The server must then be reconnected
 *   from the MCP client (in Claude Code: /mcp); most clients do not restart
 *   a stdio server on their own.
 * - unhandledRejection: log the reason and keep running. A rejected promise
 *   that nobody awaited has not interrupted synchronous code, so state is
 *   not left half-updated in the same way.
 */
export function installProcessHandlers(
  proc: Pick<NodeJS.Process, 'on'> = process,
  exit: (code: number) => void = (code) => process.exit(code),
): void {
  proc.on('uncaughtException', (error: unknown) => {
    logger.error('[FATAL] Uncaught exception; exiting. Reconnect the server from the MCP client (in Claude Code: /mcp):', describe(error));
    exit(1);
  });

  proc.on('unhandledRejection', (reason: unknown) => {
    logger.error('Unhandled promise rejection:', describe(reason));
  });
}
