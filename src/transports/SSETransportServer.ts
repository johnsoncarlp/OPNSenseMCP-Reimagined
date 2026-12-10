// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

import { createServer, Server, IncomingMessage, ServerResponse } from "http";
import { createHash, timingSafeEqual } from "crypto";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { TransportOptions } from "./types.js";
import { logger } from "../utils/logger.js";

/** Largest request body /mcp accepts (1 MiB); larger bodies get 413. */
export const MAX_BODY_BYTES = 1024 * 1024;

class BodyTooLargeError extends Error {}

/** JSON-RPC error response with no id (the request could not be read). */
function rpcError(res: ServerResponse, status: number, code: number, message: string): void {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ jsonrpc: "2.0", error: { code, message }, id: null }));
}

interface SSEConnection {
  transport: SSEServerTransport;
  sessionId: string;
}

export class SSETransportServer {
  private server: Server | null = null;
  private port: number;
  private host: string;
  private allowedOrigins: Set<string>;
  private allowedHosts: Set<string>;
  private authToken: string | undefined;
  private connections: Map<string, SSEConnection> = new Map();
  private streamableTransports: Map<string, StreamableHTTPServerTransport> =
    new Map();
  private onConnectionCallback:
    | ((transport: Transport) => Promise<void>)
    | null = null;

  constructor(options: TransportOptions = {}) {
    this.port = options.port || 3000;
    // Loopback unless asked otherwise; anything else needs MCP_AUTH_TOKEN.
    this.host = options.host || "127.0.0.1";
    this.authToken = options.authToken || undefined;
    this.allowedOrigins = new Set(
      (options.corsOrigin || "")
        .split(",")
        .map((o) => o.trim().replace(/\/+$/, "").toLowerCase())
        .filter(Boolean),
    );
    // Host header values a browser sends for this server on loopback. Any
    // other name (e.g. one an attacker re-points at 127.0.0.1) is refused
    // unless the operator lists it in MCP_ALLOWED_HOSTS.
    const p = this.port;
    this.allowedHosts = new Set(
      [`127.0.0.1:${p}`, `localhost:${p}`, `[::1]:${p}`, `${this.host}:${p}`]
        .concat((options.allowedHosts || "").split(","))
        .map((h) => h.trim().toLowerCase())
        .filter(Boolean),
    );
  }

  /** Loopback listen addresses: the only ones allowed without MCP_AUTH_TOKEN. */
  static isLoopback(host: string): boolean {
    return /^(127\.\d+\.\d+\.\d+|::1|\[::1\]|localhost)$/i.test(host);
  }

  /** Refuse unsafe combinations before listening. */
  private checkStartupConfig(): void {
    if (this.authToken) return;
    if (!SSETransportServer.isLoopback(this.host)) {
      throw new Error(
        `Refusing to listen on ${this.host} without authentication. ` +
          "Set MCP_AUTH_TOKEN to a long random string (clients then send " +
          "\"Authorization: Bearer <token>\"), or listen on 127.0.0.1.",
      );
    }
    if (this.allowedOrigins.has("*")) {
      throw new Error(
        "MCP_CORS_ORIGIN=* lets any web page call this server. Set " +
          "MCP_AUTH_TOKEN as well, or list the origins that need access.",
      );
    }
  }

  private tokenMatches(header: string | undefined): boolean {
    if (!this.authToken) return true;
    const m = /^Bearer\s+(.+)$/i.exec(header || "");
    if (!m) return false;
    const digest = (s: string) => createHash("sha256").update(s).digest();
    return timingSafeEqual(digest(m[1].trim()), digest(this.authToken));
  }

  private originAllowed(origin: string): boolean {
    return (
      this.allowedOrigins.has("*") ||
      this.allowedOrigins.has(origin.replace(/\/+$/, "").toLowerCase())
    );
  }

  /**
   * Set CORS headers and check Host, Origin and the bearer token. Returns
   * false (after answering the request) if the request must not go further.
   */
  private guardRequest(req: IncomingMessage, res: ServerResponse): boolean {
    const origin = req.headers.origin;
    const deny = (status: number, error: string) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error }));
      logger.warn(`[HTTP] Refused ${req.method} ${req.url}: ${error}`);
      return false;
    };

    // CORS: only for origins the operator allowed, never a blanket "*".
    if (origin && this.originAllowed(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader(
        "Access-Control-Allow-Methods",
        "GET, POST, DELETE, OPTIONS",
      );
      res.setHeader(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, mcp-session-id, mcp-protocol-version",
      );
      res.setHeader("Access-Control-Expose-Headers", "mcp-session-id");
    }

    // A browser always sends Origin on cross-origin requests; refuse every
    // origin that is not listed. Non-browser clients send none.
    if (origin && !this.originAllowed(origin)) {
      return deny(403, "Origin not allowed");
    }

    // Without a token, also pin the Host header (DNS rebinding).
    const host = (req.headers.host || "").toLowerCase();
    if (!this.authToken && !this.allowedHosts.has(host)) {
      return deny(403, "Host not allowed");
    }

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return false;
    }

    const path = (req.url || "/").split("?")[0];
    if (path !== "/health" && !this.tokenMatches(req.headers.authorization)) {
      res.setHeader("WWW-Authenticate", "Bearer");
      return deny(401, "Missing or wrong bearer token (MCP_AUTH_TOKEN)");
    }
    return true;
  }

  async start(): Promise<void> {
    this.checkStartupConfig();
    return new Promise((resolve, reject) => {
      this.server = createServer(async (req, res) => {
        if (!this.guardRequest(req, res)) return;

        const url = new URL(req.url || "/", "http://localhost");

        // Handle Streamable HTTP endpoint (MCP 2025-03-26 spec)
        if (url.pathname === "/mcp") {
          await this.handleStreamableHTTP(req, res);
        }
        // Handle SSE connection establishment (legacy, still supported)
        else if (req.method === "GET" && url.pathname === "/sse") {
          await this.handleSSEConnection(req, res);
        }
        // Handle message posts (SSE transport)
        else if (req.method === "POST" && url.pathname === "/messages") {
          await this.handlePostMessage(req, res);
        }
        // Health check endpoint
        else if (req.method === "GET" && url.pathname === "/health") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              status: "healthy",
              transport: "sse+streamable-http",
              port: this.port,
              sseConnections: this.connections.size,
              streamableSessions: this.streamableTransports.size,
            }),
          );
        } else {
          res.writeHead(404);
          res.end("Not Found");
        }
      });

      this.server.on("error", reject);
      this.server.listen(this.port, this.host, () => {
        logger.info(
          `MCP Server listening on http://${this.host}:${this.port}`,
        );
        logger.info(
          `- Streamable HTTP endpoint: http://${this.host}:${this.port}/mcp`,
        );
        logger.info(`- SSE endpoint: http://${this.host}:${this.port}/sse`);
        logger.info(
          `- Messages endpoint: http://${this.host}:${this.port}/messages`,
        );
        logger.info(`- Health check: http://${this.host}:${this.port}/health`);
        resolve();
      });
    });
  }

  /**
   * Handle Streamable HTTP requests on /mcp
   * Supports POST (client requests), GET (SSE stream for server notifications), DELETE (session termination)
   */
  private async handleStreamableHTTP(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const sessionId = req.headers["mcp-session-id"] as string | undefined;

    try {
      if (req.method === "POST") {
        // Parse the request body: capped in size, and bad JSON is the
        // client's error (400), not the server's.
        let body: string;
        try {
          body = await this.readRequestBody(req);
        } catch (error) {
          if (error instanceof BodyTooLargeError) {
            res.setHeader("Connection", "close");
            rpcError(res, 413, -32600, `Request body larger than ${MAX_BODY_BYTES} bytes`);
            return;
          }
          throw error;
        }
        let jsonBody: unknown;
        try {
          jsonBody = JSON.parse(body);
        } catch {
          rpcError(res, 400, -32700, "Parse error: request body is not valid JSON");
          return;
        }

        let transport: StreamableHTTPServerTransport;
        let isNewTransport = false;

        if (sessionId && this.streamableTransports.has(sessionId)) {
          // Existing session
          transport = this.streamableTransports.get(sessionId)!;
        } else if (sessionId) {
          // Unknown or expired session: 404 tells the client to initialize
          // again (MCP Streamable HTTP).
          rpcError(res, 404, -32001, "Session not found");
          return;
        } else if (
          !(Array.isArray(jsonBody)
            ? jsonBody.some((m) => isInitializeRequest(m))
            : isInitializeRequest(jsonBody))
        ) {
          // Only an initialize request may start a session. Anything else
          // without a known session is refused here, before a transport and
          // a Server are built for it.
          rpcError(res, 400, -32000, "Bad Request: no valid session; send initialize first");
          return;
        } else {
          isNewTransport = true;
          // New session - create a new transport.
          //
          // The session ID isn't assigned until the SDK processes the
          // initialize request inside handleRequest() below, so it can't be
          // read synchronously right after construction (transport.sessionId
          // would still be undefined here). Use the SDK's dedicated
          // lifecycle hooks instead, which fire at the correct moments.
          transport = new StreamableHTTPServerTransport({
            sessionIdGenerator: () => crypto.randomUUID(),
            onsessioninitialized: (newSessionId) => {
              this.streamableTransports.set(newSessionId, transport);
              logger.info(
                `New Streamable HTTP session established: ${newSessionId}`,
              );
            },
            onsessionclosed: (closedSessionId) => {
              this.streamableTransports.delete(closedSessionId);
              logger.info(
                `Streamable HTTP session closed: ${closedSessionId}`,
              );
            },
          });

          // Notify that a new connection is ready
          if (this.onConnectionCallback) {
            await this.onConnectionCallback(transport);
          }
        }

        await transport.handleRequest(req, res, jsonBody);

        // An initialize the SDK rejected leaves a transport with no session
        // that nothing will ever use again: close it (and its Server).
        if (isNewTransport && !transport.sessionId) {
          await transport.close().catch(() => {});
        }
      } else if (req.method === "GET") {
        // SSE stream for server-initiated notifications
        if (sessionId && this.streamableTransports.has(sessionId)) {
          const transport = this.streamableTransports.get(sessionId)!;
          await transport.handleRequest(req, res);
        } else {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "Missing or invalid mcp-session-id header",
            }),
          );
        }
      } else if (req.method === "DELETE") {
        // Session termination
        if (sessionId && this.streamableTransports.has(sessionId)) {
          const transport = this.streamableTransports.get(sessionId)!;
          await transport.handleRequest(req, res);
          this.streamableTransports.delete(sessionId);
          logger.info(`Streamable HTTP session terminated: ${sessionId}`);
        } else {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "Missing or invalid mcp-session-id header",
            }),
          );
        }
      } else {
        res.writeHead(405, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Method not allowed" }));
      }
    } catch (error) {
      logger.error("Error handling Streamable HTTP request:", error);
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Internal server error" }));
      }
    }
  }

  /**
   * Read the full request body as a string, at most MAX_BODY_BYTES.
   * Rejects with BodyTooLargeError past that (and stops buffering).
   */
  private readRequestBody(req: IncomingMessage): Promise<string> {
    return new Promise((resolve, reject) => {
      const declared = Number(req.headers["content-length"]);
      if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
        req.resume();
        reject(new BodyTooLargeError());
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      let done = false;
      req.on("data", (chunk: Buffer) => {
        if (done) return;
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          done = true;
          chunks.length = 0;
          reject(new BodyTooLargeError());
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => {
        if (!done) resolve(Buffer.concat(chunks).toString("utf8"));
      });
      req.on("error", (error) => {
        if (!done) reject(error);
      });
    });
  }

  private async handleSSEConnection(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    try {
      // Create a new transport for this connection
      const transport = new SSEServerTransport("/messages", res);

      // Don't call transport.start() here - Server.connect() will do it automatically

      // Extract session ID from the transport (this is set by the SDK)
      // We'll need to track this for routing POST messages
      const sessionId = this.extractSessionId(transport);

      if (sessionId) {
        this.connections.set(sessionId, { transport, sessionId });
        logger.info(`New SSE connection established: ${sessionId}`);
      }

      // Notify that a new connection is ready
      // The callback should call Server.connect() which will start the transport
      if (this.onConnectionCallback) {
        await this.onConnectionCallback(transport);
      }

      // Clean up on connection close
      req.on("close", () => {
        if (sessionId) {
          this.connections.delete(sessionId);
          logger.info(`SSE connection closed: ${sessionId}`);
        }
      });
    } catch (error) {
      logger.error("Error handling SSE connection:", error);
      // Don't write headers if SSE has already started
      if (!res.headersSent) {
        res.writeHead(500);
        res.end("Internal Server Error");
      }
    }
  }

  private async handlePostMessage(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    try {
      const url = new URL(req.url || "/", "http://localhost");
      const sessionId = url.searchParams.get("sessionId");

      if (!sessionId) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Missing sessionId parameter" }));
        return;
      }

      const connection = this.connections.get(sessionId);
      if (!connection) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid sessionId" }));
        return;
      }

      // Let the transport handle the message
      await connection.transport.handlePostMessage(req, res);
    } catch (error) {
      logger.error("Error handling POST message:", error);
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Internal server error" }));
    }
  }

  private extractSessionId(transport: SSEServerTransport): string | null {
    // The SSEServerTransport generates a session ID internally
    // We need to extract it from the transport instance
    // This is a bit of a hack, but necessary for routing
    try {
      // Access the private _sessionId property
      return (transport as any)._sessionId || null;
    } catch {
      return null;
    }
  }

  // This method allows the TransportManager to set up a callback
  // for when new connections are established
  onConnection(callback: (transport: Transport) => Promise<void>): void {
    this.onConnectionCallback = callback;
  }
}
