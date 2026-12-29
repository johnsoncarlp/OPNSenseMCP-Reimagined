// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// SSH Executor Resource for OPNsense
// Provides direct SSH access to OPNsense for CLI command execution
// This enables full automation of all OPNsense settings including those not available via API

import { Client, ConnectConfig, ClientChannel } from 'ssh2';
import { promises as fs } from 'fs';
import { homedir } from 'os';
import { join, posix } from 'path';
import { isIP } from 'net';
import { logger } from '../../utils/logger.js';
import { EventEmitter } from 'events';
import { isReadOnlyCommand, parseSimpleCommand } from './read-only-commands.js';
import { parsePins, verifyHostKey, hostKeyAlgorithmsFor } from './host-key.js';
import { RELOAD_COMMAND, RELOAD_SCRIPT } from './reload-script.js';

export interface SSHConfig {
  host: string;
  port?: number;
  username: string;
  password?: string;
  privateKey?: string;
  privateKeyPath?: string;
  passphrase?: string;
  timeout?: number;
  keepaliveInterval?: number;
  readyTimeout?: number;
  algorithms?: any; // SSH2 algorithm configuration
  /** Pinned host key fingerprint(s), `SHA256:...`, comma-separated. */
  hostKey?: string;
  /** known_hosts file consulted when no fingerprint is pinned. */
  knownHostsPath?: string;
  /** Accept a host key nothing vouches for (insecure; warns). */
  acceptAnyHostKey?: boolean;
}

/**
 * SSH is on only when OPNSENSE_SSH_HOST and a credential (OPNSENSE_SSH_KEY_PATH
 * or OPNSENSE_SSH_PASSWORD) are set. Without them the ssh_* tools are hidden
 * and nothing falls back to OPNSENSE_HOST or a key in ~/.ssh.
 */
/** `~/key` -> `<home>/key`; fs does not expand `~`. */
function expandHome(p: string | undefined): string | undefined {
  return p && (p === '~' || p.startsWith('~/')) ? join(homedir(), p.slice(1)) : p;
}

export function sshConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(env.OPNSENSE_SSH_HOST && (env.OPNSENSE_SSH_KEY_PATH || env.OPNSENSE_SSH_PASSWORD));
}

export interface CommandResult {
  success: boolean;
  stdout: string;
  stderr: string;
  exitCode: number;
  signal?: string;
  duration: number;
  command: string;
  timestamp: string;
  /** Set when dry-run mode simulated the command instead of sending it. */
  dryRun?: boolean;
}

export interface BatchCommandResult {
  success: boolean;
  results: CommandResult[];
  totalDuration: number;
  timestamp: string;
}

/**
 * Per-command timeout for a config restore. rc.reload_all reconfigures every
 * service and takes well over the default 30 s on some firewalls.
 */
export const RESTORE_TIMEOUT_MS = 300_000;

/** After the exit status: how long without output counts as the end, and how long to wait at most. */
const EXIT_QUIET_MS = 1000;
const EXIT_OUTPUT_MAX_MS = 10_000;

// The commands execute() accepts, by exact name.
const COMMAND_WHITELIST = [
  'configctl',
  'pfctl',
  'pluginctl',
  'netstat',
  'ifconfig',
  'route',
  'arp',
  'ping',
  'traceroute',
  'showmount',
  'cat',
  'grep',
  'sed',
  'awk',
  'cp',
  'mv',
  'rm',
  'ls',
  'pwd',
  'whoami',
  'date',
  'uptime',
  'df',
  'du',
  'ps',
  'top',
  'kill',
  'service',
  'sysctl',
  // Used by saveNATConfigViaSSH() to validate the rebuilt config.xml before it
  // replaces the live one. Without this the whole NAT save batch aborts at
  // validation and nat_create_port_forward can never succeed.
  'xmllint',
  '/usr/local/etc/rc.reload_all'
];
/** Any script below this directory is accepted too. */
const SCRIPTS_DIR = '/usr/local/opnsense/scripts/';

/** Appended to a timeout result: what was done, and what may still happen. */
const TIMEOUT_NOTE = 'it was sent KILL and its channel closed, but it may have completed or still be finishing on the firewall';

/** Added to the result of a command whose channel closed without an exit status. */
const DISCONNECTED_NOTE = 'The SSH connection was lost before the command ended, so its result is not known';

/** Interface names: igb0, vlan0.10, lagg0_vlan20, ... */
const INTERFACE_NAME = /^[a-z][a-z0-9_.]{0,15}$/;
/** Backup file names: letters, digits, `.`, `_`, `-`, ending in .xml. */
const BACKUP_FILE_NAME = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\.xml$/;
const BACKUP_DIR = '/conf/backup/';

/** Single-quote a word for /bin/sh. */
export function shellQuote(word: string): string {
  return `'${word.replace(/'/g, `'\\''`)}'`;
}

/**
 * Resolve a restore source to a file directly in /conf/backup. Accepts a bare
 * file name or an absolute path; throws for anything else.
 */
export function resolveBackupPath(backupPath: string): string {
  if (typeof backupPath !== 'string' || backupPath === '') {
    throw new Error('backupPath is required');
  }
  const full = backupPath.startsWith('/') ? posix.normalize(backupPath) : posix.join(BACKUP_DIR, backupPath);
  const name = full.slice(BACKUP_DIR.length);
  if (!full.startsWith(BACKUP_DIR) || !BACKUP_FILE_NAME.test(name)) {
    throw new Error(`backupPath must be a .xml file directly in ${BACKUP_DIR} (letters, digits, ".", "_", "-"), e.g. ${BACKUP_DIR}config-backup.xml`);
  }
  return full;
}

export class SSHExecutor extends EventEmitter {
  private config: SSHConfig;
  private client: Client | null = null;
  private isConnected: boolean = false;
  private connectionPromise: Promise<void> | null = null;
  private lastActivity: number = Date.now();
  private debugMode: boolean = process.env.MCP_DEBUG === 'true' || process.env.DEBUG_SSH === 'true';
  private readonly dryRun: boolean = process.env.OPNSENSE_DRY_RUN === 'true';
  private readonly readOnly: boolean = process.env.OPNSENSE_READ_ONLY === 'true';

  private idleTimer: ReturnType<typeof setInterval> | null = null;

  constructor(config?: Partial<SSHConfig>) {
    super();

    // Build configuration from environment variables and provided config
    this.config = this.buildConfig(config);
    
    // Set up auto-disconnect after idle time
    // unref(): the check must not keep the process alive on its own.
    this.idleTimer = setInterval(() => {
      if (this.isConnected && Date.now() - this.lastActivity > 300000) { // 5 minutes idle
        this.disconnect();
      }
    }, 60000); // Check every minute
    this.idleTimer.unref();
  }

  /**
   * Stop the idle check and close the connection. The executor is not used
   * after this.
   */
  dispose(): void {
    if (this.idleTimer) {
      clearInterval(this.idleTimer);
      this.idleTimer = null;
    }
    this.disconnect();
  }

  /**
   * Build SSH configuration from environment and provided config
   */
  private buildConfig(config?: Partial<SSHConfig>): SSHConfig {
    const defaultConfig: SSHConfig = {
      host: process.env.OPNSENSE_SSH_HOST || '',
      port: parseInt(process.env.OPNSENSE_SSH_PORT || '22'),
      username: process.env.OPNSENSE_SSH_USERNAME || 'root',
      password: process.env.OPNSENSE_SSH_PASSWORD,
      privateKeyPath: expandHome(process.env.OPNSENSE_SSH_KEY_PATH),
      passphrase: process.env.OPNSENSE_SSH_PASSPHRASE,
      timeout: parseInt(process.env.OPNSENSE_SSH_TIMEOUT || '30000'),
      keepaliveInterval: parseInt(process.env.OPNSENSE_SSH_KEEPALIVE || '10000'),
      readyTimeout: parseInt(process.env.OPNSENSE_SSH_READY_TIMEOUT || '20000'),
      hostKey: process.env.OPNSENSE_SSH_HOST_KEY,
      knownHostsPath: expandHome(process.env.OPNSENSE_SSH_KNOWN_HOSTS) || join(homedir(), '.ssh', 'known_hosts'),
      acceptAnyHostKey: process.env.OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY === 'true',
      algorithms: {
        kex: ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521', 'diffie-hellman-group-exchange-sha256'],
        cipher: ['aes128-gcm', 'aes128-gcm@openssh.com', 'aes256-gcm', 'aes256-gcm@openssh.com'],
        // Replaced per connection by hostKeyAlgorithmsFor() (known types first).
        serverHostKey: hostKeyAlgorithmsFor(undefined, '', 22),
        hmac: ['hmac-sha2-256', 'hmac-sha2-512', 'hmac-sha1']
      }
    };

    return { ...defaultConfig, ...config };
  }

  /**
   * Connect to OPNsense via SSH
   */
  async connect(): Promise<void> {
    if (this.isConnected) {
      return;
    }

    if (this.connectionPromise) {
      return this.connectionPromise;
    }

    this.connectionPromise = this._connect();
    try {
      await this.connectionPromise;
    } finally {
      this.connectionPromise = null;
    }
  }

  private async _connect(): Promise<void> {
    // The body awaits the key file and catches its own errors (reject).
    // eslint-disable-next-line no-async-promise-executor
    return new Promise(async (resolve, reject) => {
      // This attempt's client. Events of an earlier, failed client can still
      // arrive (its 'close' after this one started); they must not touch it.
      const client = new Client();
      try {
        this.client = client;
        
        // Load private key if configured
        let privateKey: Buffer | undefined;
        if (this.config.privateKeyPath && !this.config.password) {
          try {
            privateKey = await fs.readFile(this.config.privateKeyPath);
          } catch (err) {
            throw new Error(`Could not read the SSH private key ${this.config.privateKeyPath}: ${(err as Error).message}`);
          }
        }

        // Host key policy: pinned fingerprint, else known_hosts, else refuse
        // unless the operator opted out. Checked before authentication.
        let knownHosts: string | undefined;
        if (!this.config.hostKey && this.config.knownHostsPath) {
          knownHosts = await fs.readFile(this.config.knownHostsPath, 'utf8').catch(() => undefined);
        }
        let hostKeyError: Error | null = null;
        const verifyHost = (key: Buffer): boolean => {
          const decision = verifyHostKey(key, {
            host: this.config.host,
            port: this.config.port ?? 22,
            pins: parsePins(this.config.hostKey),
            knownHosts,
            acceptAny: this.config.acceptAnyHostKey === true,
          });
          if (!decision.ok) {
            hostKeyError = new Error(decision.message);
            logger.error(`[SSH] ${decision.message}`);
          } else if (decision.message) {
            logger.warn(`[SSH] ${decision.message}`);
          }
          return decision.ok;
        };

        const connectConfig: ConnectConfig = {
          host: this.config.host,
          port: this.config.port,
          username: this.config.username,
          password: this.config.password,
          privateKey: privateKey || this.config.privateKey,
          passphrase: this.config.passphrase,
          timeout: this.config.timeout,
          keepaliveInterval: this.config.keepaliveInterval,
          readyTimeout: this.config.readyTimeout,
          algorithms: {
            ...this.config.algorithms,
            serverHostKey: this.config.hostKey
              ? this.config.algorithms?.serverHostKey
              : hostKeyAlgorithmsFor(knownHosts, this.config.host, this.config.port ?? 22),
          },
          hostVerifier: verifyHost
        };

        // Set up event handlers
        client.on('ready', () => {
          if (this.client !== client) { client.end(); return; }
          this.isConnected = true;
          this.emit('connected');
          logger.info(`[SSH] Connected to ${this.config.host}:${this.config.port}`);
          resolve();
        });

        client.on('error', (err: Error) => {
          try {
            logger.error('[SSH] Connection error:', err);
            // Without a listener, emit('error') throws and hides the real cause.
            if (this.listenerCount('error') > 0) this.emit('error', err);
            // Rejecting a settled promise is a no-op, so this only reports a
            // failure of this attempt's handshake.
            reject(hostKeyError ?? err);
            if (this.client === client) this.handleDisconnect();
          } catch (handlerErr) {
            logger.error('[SSH] Error in connection error handler:', handlerErr);
            reject(handlerErr);
          }
        });

        client.on('end', () => {
          logger.info('[SSH] Connection ended');
          if (this.client === client) this.handleDisconnect();
        });

        client.on('close', () => {
          logger.info('[SSH] Connection closed');
          if (this.client === client) this.handleDisconnect();
          // Closed before 'ready' without an error event: fail this attempt.
          reject(hostKeyError ?? new Error('SSH connection closed before it was ready'));
        });

        // Connect
        if (this.debugMode) {
          logger.debug(`[SSH] Connecting to ${this.config.host}:${this.config.port} as ${this.config.username}`);
        }
        
        client.connect(connectConfig);
        
      } catch (err) {
        logger.error('[SSH] Failed to initiate connection:', err);
        if (this.client === client) this.client = null;
        reject(err);
      }
    });
  }

  /**
   * Handle disconnection and potential reconnection
   */
  private handleDisconnect(): void {
    this.isConnected = false;
    this.client = null;
    this.emit('disconnected');
  }

  /**
   * Disconnect from SSH
   */
  disconnect(): void {
    if (this.client && this.isConnected) {
      this.client.end();
      this.isConnected = false;
      this.client = null;
      logger.info('[SSH] Disconnected');
    }
  }

  /**
   * Execute a single command via SSH
   */
  async execute(command: string, options?: { timeout?: number; sudo?: boolean }): Promise<CommandResult> {
    // Update last activity
    this.lastActivity = Date.now();
    
    // Validate command against whitelist
    const refusal = this.refusalReason(command);
    if (refusal) {
      logger.warn(`[SSH] Refused: ${command} (${refusal})`);
      return {
        success: false,
        stdout: '',
        stderr: refusal,
        exitCode: 1,
        duration: 0,
        command,
        timestamp: new Date().toISOString()
      };
    }

    // Add sudo if requested (checked against the safety allowlist below too)
    const fullCommand = options?.sudo ? `sudo ${command}` : command;

    if ((this.readOnly || this.dryRun) && !this.isReadOnlyCommand(fullCommand)) {
      if (this.readOnly) {
        logger.warn(`[SSH Read-Only] Blocked command: ${fullCommand}`);
        return {
          success: false,
          stdout: '',
          stderr: 'Blocked: SSH executor is in read-only mode (OPNSENSE_READ_ONLY=true); this command was not sent.',
          exitCode: 1,
          duration: 0,
          command: fullCommand,
          timestamp: new Date().toISOString()
        };
      }
      logger.warn(`[SSH Dry Run] Would execute: ${fullCommand}`);
      return {
        success: true,
        stdout: `DRY RUN: command was not executed: ${fullCommand}`,
        stderr: '',
        exitCode: 0,
        duration: 0,
        command: fullCommand,
        timestamp: new Date().toISOString(),
        dryRun: true
      };
    }

    // Ensure connected
    if (!this.isConnected) {
      await this.connect();
    }
    
    if (this.debugMode) {
      logger.debug(`[SSH] Executing: ${fullCommand}`);
    }

    if (parseSimpleCommand(command)?.[0] === RELOAD_COMMAND) {
      const sudo = /^\s*sudo\s/.test(fullCommand);
      const result = await this.runScript(sudo ? 'sudo /bin/sh' : '/bin/sh', RELOAD_SCRIPT, { mutating: true, timeout: options?.timeout });
      const stderr = result.signal === 'TIMEOUT' ? 'Timed out waiting for the reload. It was not stopped and goes on, on the firewall.'
        : result.signal === 'DISCONNECTED' ? 'The SSH connection was lost during the reload, which does not stop it: it goes on, on the firewall. Check the firewall before you start another.'
          : result.stderr;
      return { ...result, command: fullCommand, stderr };
    }

    return new Promise((resolve, reject) => {
      if (!this.client) {
        reject(new Error('SSH client not initialized'));
        return;
      }

      const startTime = Date.now();
      const timeout = options?.timeout || this.config.timeout || 30000;
      let stdout = '';
      let stderr = '';
      let timedOut = false;
      let channel: ClientChannel | null = null;

      // Set up timeout. Stop the remote command too, so the next command
      // (e.g. in executeBatch) does not start while it still runs.
      const timer = setTimeout(() => {
        timedOut = true;
        if (channel) SSHExecutor.abandonChannel(channel);
        resolve({
          success: false,
          stdout,
          stderr: stderr + `\nCommand timed out; ${TIMEOUT_NOTE}`,
          exitCode: -1,
          signal: 'TIMEOUT',
          duration: Date.now() - startTime,
          command: fullCommand,
          timestamp: new Date().toISOString()
        });
      }, timeout);

      this.client.exec(fullCommand, (err: Error | undefined, stream: ClientChannel) => {
        try {
          if (err) {
            clearTimeout(timer);
            reject(err);
            return;
          }
          channel = stream;
          if (timedOut) {
            // Timed out before the channel opened: stop it now.
            SSHExecutor.abandonChannel(stream);
          }

          // Handle stream errors to prevent uncaught exceptions
          stream.on('error', (streamErr: Error) => {
            clearTimeout(timer);
            reject(streamErr);
          });

          // Handle stderr stream errors
          if (stream.stderr) {
            stream.stderr.on('error', (stderrErr: Error) => {
              clearTimeout(timer);
              reject(stderrErr);
            });
          }

          SSHExecutor.onEnd(stream, () => clearTimeout(timer), (code: number, signal?: string) => {
            if (!timedOut) {
              if (signal === 'DISCONNECTED') stderr += `\n${DISCONNECTED_NOTE}`;
              const duration = Date.now() - startTime;
              const result: CommandResult = {
                success: code === 0,
                stdout: stdout.trim(),
                stderr: stderr.trim(),
                exitCode: code,
                signal,
                duration,
                command: fullCommand,
                timestamp: new Date().toISOString()
              };

              if (this.debugMode) {
                logger.debug(`[SSH] Command completed in ${duration}ms with exit code ${code}`);
                if (stdout) logger.debug(`[SSH] stdout: ${stdout.substring(0, 200)}`);
                if (stderr) logger.debug(`[SSH] stderr: ${stderr.substring(0, 200)}`);
              }

              resolve(result);
            }
          });

          stream.on('data', (data: Buffer) => {
            stdout += data.toString();
          });

          if (stream.stderr) {
            stream.stderr.on('data', (data: Buffer) => {
              stderr += data.toString();
            });
          }
        } catch (execErr) {
          // Catch any synchronous errors in this callback
          clearTimeout(timer);
          reject(execErr);
        }
      });
    });
  }

  /**
   * Execute multiple commands in sequence
   */
  async executeBatch(commands: string[], options?: { stopOnError?: boolean; timeout?: number }): Promise<BatchCommandResult> {
    const startTime = Date.now();
    const results: CommandResult[] = [];
    let allSuccess = true;

    for (const command of commands) {
      try {
        const result = await this.execute(command, { timeout: options?.timeout });
        results.push(result);
        
        if (!result.success) {
          allSuccess = false;
          if (options?.stopOnError) {
            break;
          }
        }
      } catch (err) {
        const errorResult: CommandResult = {
          success: false,
          stdout: '',
          stderr: err instanceof Error ? err.message : 'Unknown error',
          exitCode: -1,
          duration: 0,
          command,
          timestamp: new Date().toISOString()
        };
        results.push(errorResult);
        allSuccess = false;
        
        if (options?.stopOnError) {
          break;
        }
      }
    }

    return {
      success: allSuccess,
      results,
      totalDuration: Date.now() - startTime,
      timestamp: new Date().toISOString()
    };
  }

  /**
   * Check if command is safe to execute
   */
  /**
   * Run a fixed interpreter (e.g. /usr/local/bin/php) with `script` on stdin.
   *
   * For the server's own helper scripts only, never for tool input, so it
   * skips the command whitelist. A mutating script honours read-only mode
   * (refused) and dry-run mode (not sent; stdout starts with "DRY RUN").
   */
  async runScript(interpreter: string, script: string, opts: { mutating: boolean; timeout?: number }): Promise<CommandResult> {
    const base = { command: interpreter, timestamp: new Date().toISOString(), duration: 0 };
    if (opts.mutating && this.readOnly) {
      return { ...base, success: false, stdout: '', exitCode: 1,
        stderr: 'Blocked: read-only mode (OPNSENSE_READ_ONLY=true); nothing was sent.' };
    }
    if (opts.mutating && this.dryRun) {
      return { ...base, success: true, stdout: 'DRY RUN: script was not executed', stderr: '', exitCode: 0, dryRun: true };
    }
    this.lastActivity = Date.now();
    if (!this.isConnected) await this.connect();
    return new Promise((resolve, reject) => {
      if (!this.client) { reject(new Error('SSH client not initialized')); return; }
      const start = Date.now();
      let stdout = ''; let stderr = ''; let done = false;
      let channel: ClientChannel | null = null;
      const timer = setTimeout(() => {
        done = true;
        if (channel) SSHExecutor.abandonChannel(channel);
        resolve({ ...base, success: false, stdout, stderr: stderr + `\nScript timed out; ${TIMEOUT_NOTE}`, exitCode: -1,
          signal: 'TIMEOUT', duration: Date.now() - start });
      }, opts.timeout || this.config.timeout || 30000);
      this.client.exec(interpreter, (err, stream) => {
        if (err) { clearTimeout(timer); reject(err); return; }
        channel = stream;
        if (done) { SSHExecutor.abandonChannel(stream); return; }
        stream.on('error', (e: Error) => { clearTimeout(timer); if (!done) reject(e); });
        stream.stderr?.on('error', (e: Error) => { clearTimeout(timer); if (!done) reject(e); });
        stream.on('data', (d: Buffer) => { stdout += d.toString(); });
        stream.stderr?.on('data', (d: Buffer) => { stderr += d.toString(); });
        SSHExecutor.onEnd(stream, () => clearTimeout(timer), (code: number, signal?: string) => {
          if (done) return;
          if (signal === 'DISCONNECTED') stderr += `\n${DISCONNECTED_NOTE}`;
          resolve({ ...base, success: code === 0, stdout: stdout.trim(), stderr: stderr.trim(),
            exitCode: code, signal, duration: Date.now() - start });
        });
        stream.end(script);
      });
    });
  }

  /**
   * Call `finish` once, when the command has ended. That is not always when the
   * channel closes: a service that the command started in the background can
   * keep it open for as long as it runs. The exit status comes at the real
   * end, but output may still follow it: so wait for a quiet moment, not forever.
   */
  private static onEnd(stream: ClientChannel, ended: () => void, finish: (code: number, signal?: string) => void): void {
    let finished = false;
    let quiet: NodeJS.Timeout | undefined;
    const end = (code: number, signal?: string) => {
      clearTimeout(quiet);
      if (finished) return;
      finished = true;
      ended();
      finish(code, signal);
    };
    stream.on('exit', (code: number, signal?: string) => {
      if (finished) return;
      ended();
      const latest = Date.now() + EXIT_OUTPUT_MAX_MS;
      const wait = () => {
        clearTimeout(quiet);
        if (finished) return;
        quiet = setTimeout(() => {
          end(code, signal);
          try { stream.close(); } catch { /* already closed */ }
        }, Math.max(0, Math.min(EXIT_QUIET_MS, latest - Date.now())));
      };
      wait();
      stream.on('data', wait);
      stream.stderr?.on('data', wait);
    });
    // Closed without an exit status: nobody knows how the command ended.
    stream.on('close', (code?: number | null, signal?: string) => code == null && !signal ? end(-1, 'DISCONNECTED') : end(code as number, signal));
  }

  /**
   * Stop a timed-out command: ask the server to KILL it, then close the
   * channel (sshd closes the command's pipes and hangs it up). Best effort:
   * some servers ignore the signal request, and errors here are ignored.
   */
  private static abandonChannel(stream: ClientChannel): void {
    try { stream.signal('KILL'); } catch { /* not supported or already closed */ }
    try { stream.close(); } catch { /* already closed */ }
  }

  /**
   * Why `command` may not run in any mode, or null if it may: it must be one
   * simple command (no shell metacharacters, so nothing can be chained to it)
   * whose first word is on the allowlist. This keeps commands to the intended
   * ones; it is not a sandbox (cp, rm and configctl as root can change anything).
   */
  private refusalReason(command: unknown): string | null {
    const words = parseSimpleCommand(command);
    if (!words) {
      return 'Refused: only one simple command is accepted, so no pipes, redirection, chaining, substitution or wildcards, even inside quotes. Run several commands with ssh_batch_execute.';
    }
    const name = words[0];
    // service(8) runs <rc directory>/<name>: a path there would start any program.
    if (name === 'service' && words.some(word => word.includes('/'))) {
      return 'Refused: service takes a service name, not a path.';
    }
    const isScript = name.startsWith(SCRIPTS_DIR) && name !== SCRIPTS_DIR && posix.normalize(name) === name;
    return COMMAND_WHITELIST.includes(name) || isScript
      ? null
      : 'Command not in whitelist for security reasons';
  }

  /**
   * Check if a command is known to be read-only (safe to run even in
   * dry-run/read-only mode): one simple command, no shell metacharacters,
   * and only flags and operands that show state (see read-only-commands.ts).
   * Anything not explicitly recognized is treated as a potential mutation.
   */
  private isReadOnlyCommand(command: string): boolean {
    return isReadOnlyCommand(command);
  }

  // ===== HIGH-LEVEL OPNSENSE OPERATIONS =====

  /**
   * Get routing table via SSH
   */
  async getRoutingTable(): Promise<CommandResult> {
    const result = await this.execute('netstat -rn');
    
    if (result.success && result.stdout) {
      // Parse routing table
      const routes = this.parseRoutingTable(result.stdout);
      result.stdout = JSON.stringify(routes, null, 2);
    }
    
    return result;
  }

  /**
   * Parse routing table output
   */
  private parseRoutingTable(output: string): any[] {
    const lines = output.split('\n');
    const routes = [];
    let headerFound = false;
    
    for (const line of lines) {
      if (line.includes('Destination') && line.includes('Gateway')) {
        headerFound = true;
        continue;
      }
      
      if (headerFound && line.trim()) {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 4) {
          routes.push({
            destination: parts[0],
            gateway: parts[1],
            flags: parts[2],
            interface: parts[3],
            refs: parts[4],
            use: parts[5]
          });
        }
      }
    }
    
    return routes;
  }

  /**
   * Show packet filter rules via SSH
   */
  async showPfRules(options?: { verbose?: boolean }): Promise<CommandResult> {
    const command = options?.verbose ? 'pfctl -s rules -v' : 'pfctl -s rules';
    return this.execute(command);
  }

  /**
   * Backup configuration via SSH
   */
  async backupConfig(backupName?: string): Promise<CommandResult> {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const filename = backupName || `config-backup-${timestamp}.xml`;
    if (!BACKUP_FILE_NAME.test(filename)) {
      throw new Error('backupName must be a file name ending in .xml (letters, digits, ".", "_", "-"; no directories)');
    }
    const target = shellQuote(BACKUP_DIR + filename);

    // Dry run: the copy is not made, so do not report (or list) a backup.
    if (this.dryRun && !this.readOnly) {
      logger.warn(`[SSH Dry Run] Would back up /conf/config.xml to /conf/backup/${filename}`);
      return {
        success: true,
        stdout: `DRY RUN: no backup was made. Would have copied /conf/config.xml to /conf/backup/${filename}`,
        stderr: '',
        exitCode: 0,
        duration: 0,
        command: 'backup_config',
        timestamp: new Date().toISOString(),
        dryRun: true
      };
    }

    const commands = [
      `cp /conf/config.xml ${target}`,
      `ls -la ${target}`
    ];
    
    const batch = await this.executeBatch(commands);
    
    return {
      success: batch.success,
      stdout: `Configuration backed up to /conf/backup/${filename}`,
      stderr: batch.results.map(r => r.stderr).filter(s => s).join('\n'),
      exitCode: batch.success ? 0 : 1,
      duration: batch.totalDuration,
      command: 'backup_config',
      timestamp: batch.timestamp
    };
  }

  /**
   * Restore configuration via SSH
   */
  async restoreConfig(backupPath: string): Promise<CommandResult> {
    backupPath = resolveBackupPath(backupPath);
    const commands = [
      `cp /conf/config.xml /conf/config.xml.before-restore`,
      `cp ${shellQuote(backupPath)} /conf/config.xml`,
      'configctl firmware reload',
      '/usr/local/etc/rc.reload_all'
    ];
    
    const batch = await this.executeBatch(commands, { stopOnError: true, timeout: RESTORE_TIMEOUT_MS });
    const last = batch.results.at(-1);
    if (batch.results.length === commands.length && ['TIMEOUT', 'DISCONNECTED'].includes(last?.signal ?? '')) {
      last!.stderr = `The result is not known. ${backupPath} was copied to /conf/config.xml. ${last!.stderr}`;
    }
    
    return {
      success: batch.success,
      stdout: batch.success ? `Configuration restored from ${backupPath}` : 'Restore failed',
      stderr: batch.results.map(r => r.stderr).filter(s => s).join('\n'),
      exitCode: batch.success ? 0 : 1,
      duration: batch.totalDuration,
      command: 'restore_config',
      timestamp: batch.timestamp
    };
  }

  /**
   * Get system status via SSH
   */
  async getSystemStatus(): Promise<CommandResult> {
    // No pipes: read-only mode accepts only single simple commands, so long
    // outputs are cut to 20 lines here instead of with `| head -20`.
    const commands = [
      'uptime',
      'df -h',
      'top -b -n 1',
      'pfctl -s info',
      'netstat -s'
    ];
    
    const batch = await this.executeBatch(commands);
    const head20 = (text?: string) => (text || '').split('\n').slice(0, 20).join('\n');
    
    const sections = [
      '=== System Uptime ===',
      batch.results[0]?.stdout || '',
      '\n=== Disk Usage ===',
      batch.results[1]?.stdout || '',
      '\n=== Process Status ===',
      head20(batch.results[2]?.stdout),
      '\n=== Firewall Status ===',
      batch.results[3]?.stdout || '',
      '\n=== Network Statistics ===',
      head20(batch.results[4]?.stdout)
    ];
    
    return {
      success: batch.success,
      stdout: sections.join('\n'),
      stderr: batch.results.map(r => r.stderr).filter(s => s).join('\n'),
      exitCode: batch.success ? 0 : 1,
      duration: batch.totalDuration,
      command: 'get_system_status',
      timestamp: batch.timestamp
    };
  }

  /**
   * Test connectivity between VLANs
   */
  async testVLANConnectivity(sourceInterface: string, targetIP: string): Promise<CommandResult> {
    if (typeof sourceInterface !== 'string' || !INTERFACE_NAME.test(sourceInterface)) {
      throw new Error('sourceInterface must be an interface name such as igb0 or vlan0.10');
    }
    // IPv4 only, as before: the source address is the interface's inet address.
    if (typeof targetIP !== 'string' || isIP(targetIP) !== 4) {
      throw new Error('targetIP must be an IPv4 address');
    }

    // Look up the interface address here, not in a subshell. -n: never load a driver.
    const shown = await this.execute(`ifconfig -n ${shellQuote(sourceInterface)}`);
    const sourceIP = (shown.stdout || '').split('\n')
      .map(line => line.trim())
      .filter(line => line.startsWith('inet '))
      .map(line => line.slice('inet '.length).split(/\s/)[0])
      .find(addr => isIP(addr) === 4);
    if (!shown.success || !sourceIP) {
      return {
        success: false,
        stdout: shown.stdout,
        stderr: shown.stderr || `No IPv4 address found on ${sourceInterface}`,
        exitCode: 1,
        duration: shown.duration,
        command: 'test_vlan_connectivity',
        timestamp: shown.timestamp
      };
    }

    const commands = [
      `ping -c 3 -S ${shellQuote(sourceIP)} ${shellQuote(targetIP)}`,
      `traceroute -i ${shellQuote(sourceInterface)} -m 5 ${shellQuote(targetIP)}`
    ];
    
    const batch = await this.executeBatch(commands);
    
    return {
      success: batch.success,
      stdout: batch.results.map(r => r.stdout).filter(s => s).join('\n\n'),
      stderr: batch.results.map(r => r.stderr).filter(s => s).join('\n'),
      exitCode: batch.success ? 0 : 1,
      duration: batch.totalDuration,
      command: 'test_vlan_connectivity',
      timestamp: batch.timestamp
    };
  }

}

export default SSHExecutor;