// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors

export type TransportType = "stdio" | "sse" | "streamable-http";

export interface TransportOptions {
  port?: number;
  host?: string;
  /** Comma-separated origins allowed to call the server from a browser; none by default. */
  corsOrigin?: string;
  /** Bearer token required on every request except /health (MCP_AUTH_TOKEN). */
  authToken?: string;
  /** Extra Host header values to accept, comma-separated (MCP_ALLOWED_HOSTS). */
  allowedHosts?: string;
}
