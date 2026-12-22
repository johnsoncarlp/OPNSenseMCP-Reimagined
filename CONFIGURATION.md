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
  -- npx -y https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/releases/download/v1.4.1/opnsense-mcp-reimagined-1.4.1.tgz
```

The `configure` tool can also supply the host and credentials at run time. It
cannot change the safety modes.

## OPNsense API (required)

| Variable | Description |
|---|---|
| `OPNSENSE_HOST` | URL of the firewall, e.g. `https://192.168.1.1` or `https://fw.example.net:8443` |
| `OPNSENSE_API_KEY` | API key (System > Access > Users > API keys) |
| `OPNSENSE_API_SECRET` | API secret |
| `OPNSENSE_READ_API_KEY`, `OPNSENSE_READ_API_SECRET` | Optional second key, for reads only. See [Separate keys](#separate-keys-for-reads-and-changes) |
| `OPNSENSE_MCP_CONFIG` | Optional path to a file with these settings, so the keys stay out of the MCP client's config. See [Settings file](#settings-file) |

Give the API user only the privileges you need:
[docs/PERMISSIONS.md](docs/PERMISSIONS.md) lists them per feature, with a script
that creates the user.

### Settings file

The MCP client's config (`.mcp.json`, `claude_desktop_config.json`) is often
shared, copied between projects or read by the agents working there. Keep the
keys in a file of their own instead, and point the server at it:

```bash
cat > ~/.config/opnsense-mcp.json <<'JSON'
{
  "OPNSENSE_HOST": "https://192.0.2.1",
  "OPNSENSE_API_KEY": "your-api-key",
  "OPNSENSE_API_SECRET": "your-api-secret"
}
JSON
chmod 600 ~/.config/opnsense-mcp.json
claude mcp add opnsense -e OPNSENSE_MCP_CONFIG=~/.config/opnsense-mcp.json -e OPNSENSE_READ_ONLY=true -- npx -y <release .tgz URL>
```

- It is a JSON object of any `OPNSENSE_*` settings: strings, numbers or
  booleans. Anything else stops the server with the reason.
- A setting that is also in the environment comes from the environment, so
  existing configs keep working, and you can move the keys out one at a time.
- On Linux and macOS the server refuses a file that group or others may read
  or change: `chmod 600`, as for an SSH key.
- It is read once, when the server starts. Error messages name the file and
  the setting, never a value.
- An agent that can read the file can still read the keys. Keep it outside
  the folders the agent works in, or run the server as its own user.

### Separate keys for reads and changes

With a second key, `OPNSENSE_READ_API_KEY`, the server uses the weakest key
that is enough for each call:

- Tools that only look use the read key. Everything else uses
  `OPNSENSE_API_KEY`, and so do `ping_host`, `traceroute_host` and
  `port_probe`, because OPNsense saves their settings first.
- If OPNsense refuses the read key, the call fails. It is never tried again
  with the other key.
- With `OPNSENSE_READ_ONLY=true`, or a role that only looks, the write key is
  checked at startup and not used after that.
- With half a key pair, or a read key that does not work, every call fails and
  says so. `test_connection` shows whether each key works.
- `configure` replaces both keys with the one it is given.

Create the two users with `scripts/create-api-user.mjs`, for example with
`--role viewer` and `--role firewall-admin`. The read key's user has "Deny config
write", which stops changes to the configuration but not every action: see
[docs/PERMISSIONS.md](docs/PERMISSIONS.md#read-only-users) for what it can still
do, and keep it as secret as the other key.

This limits mistakes and server bugs, not someone who can read the server's
settings: one process holds both keys. Two server entries with one key each
are stricter. SSH has its own login and is not covered.

## Safety modes

| Variable | Default | Effect |
|---|---|---|
| `OPNSENSE_ROLE` | none | Which tools clients may use, by area: `viewer`, `operator`, `firewall-admin`, `dns-admin`, `admin`, or your own. Combine them with commas. See [docs/ROLES.md](docs/ROLES.md) |
| `OPNSENSE_ROLES_FILE` | none | JSON file with your own roles |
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
| `OPNSENSE_SSH_HOST_KEY` | | The firewall's host key fingerprint, `SHA256:...` as `ssh-keygen -lf` prints it (several: comma-separated). When set, only a matching key is accepted |
| `OPNSENSE_SSH_KNOWN_HOSTS` | `~/.ssh/known_hosts` | known_hosts file used when no fingerprint is pinned |
| `OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY` | `false` | `true` accepts an unverified host key, with a warning, when no fingerprint is pinned and known_hosts has no entry for the host. Not recommended |

### Host key

The server checks the firewall's SSH host key before it sends any credential:

1. If `OPNSENSE_SSH_HOST_KEY` is set, the key must match it.
2. Otherwise the key must match the host's entry in known_hosts (plain or
   hashed entries, `[host]:port` for a port other than 22). If known_hosts
   lists the host, any other key is refused, also one of another type, and
   also with the opt-out below.
3. A key that nothing vouches for is refused, unless
   `OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY=true` and known_hosts has no
   entry for the host.

Which key the firewall presents depends on the algorithms offered. Like
OpenSSH, the server offers Ed25519 first, then ECDSA, then RSA (rsa-sha2-512
and rsa-sha2-256; SHA-1 `ssh-rsa` signatures are not offered). When known_hosts
lists the host, its key types are offered first, so the key there is the one
presented. A pinned fingerprint is therefore normally the Ed25519 key's:

```bash
ssh-keyscan -t ed25519 <firewall> | ssh-keygen -lf -
```

Compare that with the firewall's own copy on its console
(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) before pinning it; the
error message also shows the fingerprint the firewall presented. If you have
already connected with `ssh` from this machine, known_hosts usually holds the
key and nothing needs to change.

## Local files

| Variable | Default | Description |
|---|---|---|
| `BACKUP_ENABLED` | `true` | `false` turns the backup tools off |
| `BACKUP_PATH` | `~/.opnsense-mcp/backups` | Where downloaded config backups are kept |
| `MACRO_STORAGE_PATH` | `~/.opnsense-mcp/macros` | Recorded macros, readable by the owner only. Fields whose names suggest a secret (password, key, token, certificate, private key, PSK, seed, content and similar) are stored as `[REDACTED]`, and response bodies of reads are not kept. A call with a redacted field is not replayed; to replay it, edit the recording so the field is a `{{parameter}}` and pass the value when playing. The matching is by field name, so treat recordings as sensitive anyway |
| `CAPTURE_PATH` | `~/.opnsense-mcp/captures` | Where `download_packet_capture` saves captures. It writes only here, never replaces a file, and creates files readable by the server's user only |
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
| `MCP_AUTH_TOKEN` | | Bearer token for the HTTP transports. Clients send `Authorization: Bearer <token>` on every request (`/health` excepted). Required when listening on anything but loopback |
| `MCP_CORS_ORIGIN` | | Browser origins allowed to call the HTTP transports, comma-separated (e.g. `http://localhost:6274` for the MCP Inspector). None by default. `*` is accepted only together with `MCP_AUTH_TOKEN` |
| `MCP_ALLOWED_HOSTS` | | Extra `Host` header values to accept without a token, comma-separated `name:port` |

The HTTP transports refuse:

- a request from a browser page whose origin is not in `MCP_CORS_ORIGIN`
  (CORS headers are sent only to listed origins);
- without `MCP_AUTH_TOKEN`, a request whose `Host` header is not
  `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>` (or in
  `MCP_ALLOWED_HOSTS`), which stops DNS-rebinding pages;
- with `MCP_AUTH_TOKEN`, a request without the token.

Without `MCP_AUTH_TOKEN` the server only starts on a loopback address, and
any local process or user on this machine can call it; on a shared host, set
a token. Generate
a token with e.g. `openssl rand -hex 32`. `docker-compose.sse.yml` runs the
server in a container, which listens on 0.0.0.0, so it needs the token; the
port is published on localhost.

## Logging

| Variable | Default | Description |
|---|---|---|
| `LOG_LEVEL` | `INFO` | `ERROR`, `WARN`, `INFO` or `DEBUG` |
| `LOG_FILE` | | Also log to this file (logs always go to stderr). A new file is created readable by its owner only |
| `LOG_MAX_SIZE` | 10 MB | Rotate the log file at this size (bytes) |
| `LOG_MAX_FILES` | `5` | Rotated files to keep |
| `MCP_DEBUG` | `false` | Debug output from every resource. `DEBUG_SSH`, `DEBUG_NAT`, `DEBUG_FIREWALL` and `DEBUG_INTERFACES` turn it on for one area |
