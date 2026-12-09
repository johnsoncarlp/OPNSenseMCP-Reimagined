// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors

export type TransportType = "stdio" | "sse" | "streamable-http";

export interface TransportOptions {
  port?: number;
  host?: string;
  corsOrigin?: string;
}
