# Configuration

The server is configured only through environment variables, set in your MCP
client's config (Claude Code, Claude Desktop, …). It does not read a `.env`
file; from a source checkout you can use one with
`node --env-file=.env dist/index.js`.

```bash
claude mcp add opnsense \
  -e OPNSENSE_HOST=https://192.168.1.1 \
  -e OPNSENSE_API_KEY=your-api-key -e OPNSENSE_API_SECRET=your-api-secret \
  -e OPNSENSE_READ_ONLY=true \
  -- npx -y https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/releases/download/v1.0.0/opnsense-mcp-reimagined-1.0.0.tgz
```

The `configure` tool can also supply the host and credentials at run time. It
cannot change the safety modes.

## OPNsense API (required)

| Variable | Description |
|---|---|
| `OPNSENSE_HOST` | URL of the firewall, e.g. `https://192.168.1.1` or `https://fw.example.net:8443` |
| `OPNSENSE_API_KEY` | API key (System > Access > Users > API keys) |
| `OPNSENSE_API_SECRET` | API secret |

Give the API user only the privileges you need. Reading NAT before 26.1 needs
"Diagnostics: Configuration History".

## Safety modes

| Variable | Default | Effect |
|---|---|---|
| `OPNSENSE_READ_ONLY` | `false` | `true`: every mutating API call and SSH command is refused, and write tools are hidden |
| `OPNSENSE_DRY_RUN` | `false` | `true`: write tools run, but each request is logged (method, path and payload keys; the payload, with secrets redacted, at `LOG_LEVEL=debug`) and not sent |

Only the operator can set these; no tool call can change them. If both are
set, read-only wins. Start a new setup with `OPNSENSE_READ_ONLY=true`, move to
`OPNSENSE_DRY_RUN=true` to review what an agent would change, then remove
both. [docs/features/safety-modes.md](docs/features/safety-modes.md) explains
how they are enforced.

## TLS

| Variable | Default | Description |
|---|---|---|
| `OPNSENSE_CA_PATH` | | PEM file with the CA that issued the web GUI certificate, or the certificate itself if it is self-signed. Use this for a self-signed or private-CA firewall |
| `OPNSENSE_VERIFY_SSL` | `true` | `false` turns certificate checks off, so anyone on the network path can impersonate the firewall and read the API key and secret. The server logs a warning. Use `OPNSENSE_CA_PATH` instead |
| `OPNSENSE_CLIENT_CERT_PATH`, `OPNSENSE_CLIENT_KEY_PATH` | | Client certificate and key (PEM), if the web GUI requires one |
| `OPNSENSE_CLIENT_CERT_PFX_PATH` | | The same as one PKCS#12 file |
| `OPNSENSE_CLIENT_CERT_PASSPHRASE` | | Passphrase for the key or PFX |

Export the CA from System > Trust > Authorities in the OPNsense GUI (or the
web GUI certificate from System > Trust > Certificates, if it is
self-signed). The host name or address in `OPNSENSE_HOST` must be one the
certificate names. Node.js does not read the operating system's trust store
unless `NODE_EXTRA_CA_CERTS` or `--use-system-ca` is set, so trusting the CA
on the machine alone is not enough. An `http://` host sends the API key and
secret unencrypted; the server logs a warning for it.

## SSH (optional)

Needed only for the `ssh_*` tools, and for changing port forwards before 26.1
and the NAT mode before 26.1.11, which the API cannot do on those releases.
SSH is on only when `OPNSENSE_SSH_HOST` and a key or password are set;
otherwise the `ssh_*` tools are hidden. Nothing falls back to
`OPNSENSE_HOST` or to a key in `~/.ssh`.

| Variable | Default | Description |
|---|---|---|
| `OPNSENSE_SSH_HOST` | | Firewall address; required for SSH |
| `OPNSENSE_SSH_USERNAME` | `root` | |
| `OPNSENSE_SSH_KEY_PATH` | | Private key (preferred); `~/` is expanded. This or the password is required for SSH |
| `OPNSENSE_SSH_PASSPHRASE` | | Passphrase for the key |
| `OPNSENSE_SSH_PASSWORD` | | Password, if not using a key |
| `OPNSENSE_SSH_PORT` | `22` | |
| `OPNSENSE_SSH_TIMEOUT` | `30000` | Command timeout (ms) |
| `OPNSENSE_SSH_READY_TIMEOUT` | `20000` | Connection timeout (ms) |
| `OPNSENSE_SSH_KEEPALIVE` | `10000` | Keepalive interval (ms) |

## Local files

| Variable | Default | Description |
|---|---|---|
| `BACKUP_ENABLED` | `true` | `false` turns the backup tools off |
| `BACKUP_PATH` | `~/.opnsense-mcp/backups` | Where downloaded config backups are kept |
| `MACRO_STORAGE_PATH` | `~/.opnsense-mcp/macros` | Recorded macros |
| `IAC_ENABLED` | `true` | `false` hides the `iac_*` tools. Their deployment state is kept in `~/.opnsense-mcp/state` |

## Interface names

`OPNSENSE_INTERFACE_MAPPINGS` maps friendly names to OPNsense interface
identifiers, as JSON, e.g. `{"dmz":"opt3","iot":"opt4"}`.

## Transport

| Variable | Default | Description |
|---|---|---|
| `MCP_TRANSPORT` | `stdio` | `stdio`, `sse` or `streamable-http` (or `--transport`) |
| `MCP_SSE_PORT` | `3000` | Listen port for the HTTP transports (or `--port`) |
| `MCP_SSE_HOST` | `127.0.0.1` | Listen address (or `--host`) |
| `MCP_CORS_ORIGIN` | `*` | Allowed CORS origin for the HTTP transports |

The HTTP transports have no authentication of their own. Keep them on
localhost, or put something in front that authenticates.
`docker-compose.sse.yml` runs them in a container, published on localhost.

## Logging

| Variable | Default | Description |
|---|---|---|
| `LOG_LEVEL` | `INFO` | `ERROR`, `WARN`, `INFO` or `DEBUG` |
| `LOG_FILE` | | Also log to this file (logs always go to stderr). A new file is created readable by its owner only |
| `LOG_MAX_SIZE` | 10 MB | Rotate the log file at this size (bytes) |
| `LOG_MAX_FILES` | `5` | Rotated files to keep |
| `MCP_DEBUG` | `false` | Debug output from every resource. `DEBUG_SSH`, `DEBUG_NAT`, `DEBUG_FIREWALL` and `DEBUG_INTERFACES` turn it on for one area |
