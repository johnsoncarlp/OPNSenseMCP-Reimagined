# SPDX-License-Identifier: MIT
# Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
# Copyright (c) 2026 Carl Johnson

# OPNsense MCP server over HTTP (SSE at /sse, Streamable HTTP at /mcp).
# Builds the same package a GitHub release ships, then installs it on a clean image.

FROM node:22-alpine AS build
WORKDIR /src
COPY package.json tsconfig.json README.md LICENSE ./
COPY src ./src
RUN npm install --ignore-scripts --no-audit --no-fund && npm pack

FROM node:22-alpine
COPY --from=build /src/opnsense-mcp-reimagined-*.tgz /tmp/pkg.tgz
RUN npm install -g --no-audit --no-fund /tmp/pkg.tgz && rm /tmp/pkg.tgz \
 && mkdir -p /data && chown node:node /data
USER node
ENV BACKUP_PATH=/data/backups MACRO_STORAGE_PATH=/data/macros HOME=/data
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "require('http').get('http://localhost:3000/health', (res) => { process.exit(res.statusCode === 200 ? 0 : 1); })"
# 0.0.0.0 inside the container; publish the port on localhost only (see docker-compose.sse.yml).
CMD ["opnsense-mcp-reimagined", "--transport", "sse", "--port", "3000", "--host", "0.0.0.0"]
