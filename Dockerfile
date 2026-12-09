# SPDX-License-Identifier: MIT
# Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
# Copyright (c) 2026 Carl Johnson

# OPNsense MCP server over HTTP (SSE at /sse, Streamable HTTP at /mcp).
# Builds the same package a GitHub release ships, then installs it on a clean image.

FROM oven/bun:1.4.5-alpine AS bun

FROM node:22-alpine AS build
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
WORKDIR /src
COPY package.json bun.lock tsconfig.json README.md LICENSE ./
COPY src ./src
# Dependencies exactly as in bun.lock, at build and at run time: build and
# pack, then install the packed package's production dependencies from the
# same lockfile.
RUN bun install --frozen-lockfile --ignore-scripts && npm pack \
 && mkdir /app && tar -xzf opnsense-mcp-reimagined-*.tgz -C /app --strip-components=1 \
 && cp bun.lock /app/ && cd /app && bun install --frozen-lockfile --production --ignore-scripts

FROM node:22-alpine
COPY --from=build /app /usr/local/lib/opnsense-mcp-reimagined
RUN ln -s /usr/local/lib/opnsense-mcp-reimagined/dist/index.js /usr/local/bin/opnsense-mcp-reimagined \
 && mkdir -p /data && chown node:node /data
USER node
ENV BACKUP_PATH=/data/backups MACRO_STORAGE_PATH=/data/macros HOME=/data
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "require('http').get('http://localhost:3000/health', (res) => { process.exit(res.statusCode === 200 ? 0 : 1); })"
# 0.0.0.0 inside the container; publish the port on localhost only (see docker-compose.sse.yml).
CMD ["opnsense-mcp-reimagined", "--transport", "sse", "--port", "3000", "--host", "0.0.0.0"]
