// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Read-only command check for SSHExecutor under OPNSENSE_READ_ONLY and
 * OPNSENSE_DRY_RUN.
 *
 * A command passes only if all of these hold:
 *
 * 1. It contains no shell metacharacters, glob characters or control
 *    characters, so it is a single simple command whose words reach the
 *    binary unchanged: no `;`, `&`, `|`, `$`, backticks, redirection,
 *    subshells, braces, backslashes, `!`, `*`, `?`, `[`, `]` or newlines.
 *    This is checked on the raw string, inside quotes too.
 * 2. It splits into words the way the shell would (single and double quotes
 *    group words; adjacent quoted parts join), optionally after a bare `sudo`.
 * 3. The first word is a binary in {@link VALIDATORS}, and every argument
 *    passes that binary's validator. Validators allowlist the flags and
 *    operands that only show state; anything unknown is refused.
 *
 * Validators also keep commands bounded: anything that would run without end
 * (ping without a small count, netstat -w, top outside batch mode, reading a
 * device) is refused, because a timed-out SSH command may keep running.
 *
 * Reading files is a read: cat, grep and xmllint may read anything root can,
 * including /conf/config.xml (the API serves config backups too).
 *
 * Anything not recognized is treated as a possible change, by design.
 */

import { posix } from 'path';

/** Characters that let one string run more than one command, or rewrite it. */
const SHELL_METACHARACTERS = /[;&|$`<>(){}\\!*?[\]]/;

/** Control characters other than tab (newline, CR, NUL, ...). */
function hasControlCharacter(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code < 0x20 && code !== 0x09) || code === 0x7f) return true;
  }
  return false;
}

/** Interface names: igb0, vlan0.10, lagg0_vlan20, ... */
const IFACE = /^[a-z][a-z0-9_.]{0,15}$/;
const NUMBER = /^[0-9]+(\.[0-9]+)?$/;
const HOST = /^[A-Za-z0-9:][A-Za-z0-9.:_%-]*$/;
/** pf anchor path: name segments separated by "/", no "." or ".." segment. */
const ANCHOR = /^(?!.*(^|\/)\.{1,2}(\/|$))[A-Za-z0-9_][A-Za-z0-9_.-]*(\/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$/;

/** An integer in [min, max]. */
const intIn = (min: number, max: number) => (v: string | true | undefined) =>
  typeof v === 'string' && /^[0-9]+$/.test(v) && Number(v) >= min && Number(v) <= max;
/** A number (decimals allowed) in [min, max]. */
const numIn = (min: number, max: number) => (v: string | true | undefined) =>
  typeof v === 'string' && NUMBER.test(v) && Number(v) >= min && Number(v) <= max;

/** Device files (/dev/zero, /dev/random, ...) never end; reading one is refused. */
const DEVICE = { test: (word: string) => /\/dev(\/|$)/.test(posix.normalize(word)) };
const NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/;

/**
 * Split a command into words like /bin/sh would, for a string already known
 * to hold no metacharacters. Returns null on an unterminated quote.
 */
export function splitWords(command: string): string[] | null {
  const words: string[] = [];
  let current = '';
  let inWord = false;
  let quote: '"' | "'" | null = null;
  for (const ch of command) {
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      inWord = true;
      continue;
    }
    if (ch === ' ' || ch === '\t') {
      if (inWord) words.push(current);
      current = '';
      inWord = false;
      continue;
    }
    current += ch;
    inWord = true;
  }
  if (quote) return null;
  if (inWord) words.push(current);
  return words;
}

/**
 * The words of `command` without a leading bare `sudo`, or null unless it is
 * one simple command whose words reach the binary unchanged (points 1 and 2
 * above). Normal mode uses this too, before its allowlist.
 */
export function parseSimpleCommand(command: unknown): string[] | null {
  if (typeof command !== 'string') return null;
  if (SHELL_METACHARACTERS.test(command) || hasControlCharacter(command)) return null;
  const words = splitWords(command);
  if (!words) return null;
  if (words[0] === 'sudo') words.shift();
  return words.length ? words : null;
}

interface FlagSpec {
  /** Single-letter flags without a value; may be clustered (`-rn`). */
  flags?: string;
  /** Single-letter flags that take a value, and the value's pattern. */
  valueFlags?: Record<string, RegExp>;
  /** Pattern every operand (non-flag word) must match. */
  operand?: RegExp;
  minOperands?: number;
  maxOperands?: number;
}

interface ParsedArgs {
  flags: Map<string, string | true>;
  operands: string[];
}

/**
 * getopt-style parse of `args` against `spec`. Returns null if any flag is
 * unknown, any value or operand fails its pattern, or the operand count is
 * out of range. Flags are accepted anywhere, so a flag after an operand is
 * still checked.
 */
function parseFlags(args: string[], spec: FlagSpec): ParsedArgs | null {
  const flags = new Map<string, string | true>();
  const operands: string[] = [];
  const noValue = spec.flags ?? '';
  const withValue = spec.valueFlags ?? {};
  for (let i = 0; i < args.length; i++) {
    const word = args[i];
    if (word.startsWith('-') && word.length > 1) {
      if (word.startsWith('--')) return null;
      for (let j = 1; j < word.length; j++) {
        const letter = word[j];
        if (Object.prototype.hasOwnProperty.call(withValue, letter)) {
          let value = word.slice(j + 1);
          if (value === '') {
            i++;
            if (i >= args.length) return null;
            value = args[i];
          }
          if (!withValue[letter].test(value)) return null;
          flags.set(letter, value);
          break;
        }
        if (!noValue.includes(letter)) return null;
        flags.set(letter, true);
      }
      continue;
    }
    if (!spec.operand || !spec.operand.test(word)) return null;
    operands.push(word);
  }
  if (operands.length < (spec.minOperands ?? 0)) return null;
  if (operands.length > (spec.maxOperands ?? 0)) return null;
  return { flags, operands };
}

const flagsOnly = (spec: FlagSpec) => (args: string[]) => parseFlags(args, spec) !== null;

/** Any arguments: binaries with no option that writes or changes state. */
const anyArgs = () => true;

/** pfctl -s modifiers (pfctl accepts any prefix of these). */
const PFCTL_SHOW = ['queue', 'rules', 'Anchors', 'Sources', 'nat', 'info', 'Running', 'labels',
  'timeouts', 'memory', 'Tables', 'osfp', 'Interfaces', 'all', 'states', 'ether', 'creatorids'];

function pfctl(args: string[]): boolean {
  const parsed = parseFlags(args, {
    flags: 'vrq',
    valueFlags: {
      s: /^[A-Za-z]+$/,
      a: ANCHOR,
      i: IFACE,
      t: NAME,
      T: /^(show|test)$/,
    },
    operand: HOST,
    maxOperands: 64,
  });
  if (!parsed) return false;
  const show = parsed.flags.get('s');
  const table = parsed.flags.get('T');
  if ((show === undefined) === (table === undefined)) return false; // exactly one of -s / -T
  if (typeof show === 'string') {
    if (!PFCTL_SHOW.some(name => name.startsWith(show))) return false;
    return parsed.operands.length === 0;
  }
  // -t <table> -T show|test [addresses...]
  if (!parsed.flags.has('t')) return false;
  return table === 'test' ? parsed.operands.length > 0 : parsed.operands.length === 0;
}

function ifconfig(args: string[]): boolean {
  const parsed = parseFlags(args, {
    flags: 'adlmnuvL',
    valueFlags: { g: NAME },
    operand: IFACE,
    maxOperands: 1,
  });
  if (!parsed) return false;
  if (!parsed.operands.length) return true;
  // Flags only before the operand: words after an interface name are
  // parameters that configure it.
  if (args[args.length - 1] !== parsed.operands[0]) return false;
  // With -a/-l the operand is an address family, not an interface.
  if (parsed.flags.has('a') || parsed.flags.has('l')) {
    return /^(inet|inet6|link|ether)$/.test(parsed.operands[0]);
  }
  // ifconfig <name> loads the if_<name> driver if it is missing; -n stops that.
  return parsed.flags.has('n');
}

function ping(args: string[]): boolean {
  const parsed = parseFlags(args, {
    flags: 'nqvDoa46',
    valueFlags: { c: NUMBER, i: NUMBER, S: HOST, s: NUMBER, t: NUMBER, W: NUMBER, m: NUMBER },
    operand: HOST, minOperands: 1, maxOperands: 1,
  });
  if (!parsed) return false;
  const f = parsed.flags;
  // A small count is required; no faster than one per second; normal sizes.
  return intIn(1, 10)(f.get('c')) &&
    (!f.has('i') || numIn(1, 60)(f.get('i'))) &&
    (!f.has('s') || intIn(0, 1472)(f.get('s'))) &&
    (!f.has('t') || intIn(1, 60)(f.get('t'))) &&
    (!f.has('W') || intIn(0, 10000)(f.get('W')));
}

function top(args: string[]): boolean {
  const parsed = parseFlags(args, {
    flags: 'CHIPSabijntuwz',
    valueFlags: { d: NUMBER, s: NUMBER, m: /^(io|cpu)$/, o: NAME, U: NAME, J: NAME, p: NUMBER },
    operand: /^[0-9]+$/, maxOperands: 1,
  });
  if (!parsed) return false;
  const f = parsed.flags;
  // Batch mode only, a few displays at most.
  return (f.has('b') || f.has('n')) &&
    (!f.has('d') || intIn(1, 3)(f.get('d'))) &&
    (!f.has('s') || intIn(1, 5)(f.get('s')));
}

/** Readers: any flags, but no device files (and so no endless input). */
const noDevices = (args: string[]) => !args.some(word => DEVICE.test(word));

function route(args: string[]): boolean {
  const words = [...args];
  while (words.length && /^-[nv46]+$/.test(words[0])) words.shift();
  if (!/^(get|show)$/.test(words.shift() ?? '')) return false;
  while (words.length && /^-(inet6?|4|6|host|net)$/.test(words[0])) words.shift();
  return words.length === 1 && HOST.test(words[0]) && !/^-/.test(words[0]);
}

function arp(args: string[]): boolean {
  const parsed = parseFlags(args, { flags: 'an', valueFlags: { i: IFACE } });
  return parsed !== null && parsed.flags.has('a');
}

function date(args: string[]): boolean {
  // Setting the clock takes a bare [[[[cc]yy]mm]dd]HH]MM[.ss] operand; only
  // display flags and a +format are allowed.
  return args.every(word => word === '-u' || word === '-R' || word.startsWith('+'));
}

function service(args: string[]): boolean {
  return args.length === 2 && NAME.test(args[0]) && /^(one)?status$/.test(args[1]);
}

function xmllint(args: string[]): boolean {
  // Only --noout, --nonet and absolute file paths: --output and friends write
  // files, and a URL or network DTD would make the firewall fetch it.
  const files = args.filter(word => word !== '--noout' && word !== '--nonet');
  return args.includes('--noout') && args.includes('--nonet') && files.length > 0 &&
    files.every(word => word.startsWith('/') && !DEVICE.test(word));
}

/** Per-binary argument validators. A binary that is not here is never read-only. */
const VALIDATORS: Record<string, (args: string[]) => boolean> = {
  // -z (zero counters) is not allowed, nor -w (repeats without end).
  netstat: flagsOnly({
    flags: 'aAbdhilLmnQrRsSTWx46',
    valueFlags: { f: /^(inet|inet6|unix|link|netgraph|pfkey)$/, I: IFACE, p: NAME },
  }),
  ifconfig,
  route,
  arp,
  // No -f (flood); -c 1-10 required. Exactly one destination.
  ping,
  traceroute: (args: string[]) => {
    const parsed = parseFlags(args, {
      flags: 'nIdFrSUve',
      valueFlags: { i: IFACE, m: NUMBER, q: NUMBER, w: NUMBER, s: HOST, f: NUMBER, p: NUMBER, P: NAME },
      operand: /^[A-Za-z0-9:][A-Za-z0-9.:_%-]*$/, minOperands: 1, maxOperands: 2,
    });
    if (!parsed) return false;
    const f = parsed.flags;
    return (!f.has('m') || intIn(1, 64)(f.get('m'))) &&
      (!f.has('q') || intIn(1, 3)(f.get('q'))) &&
      (!f.has('w') || intIn(1, 5)(f.get('w')));
  },
  showmount: flagsOnly({ flags: 'ade3', operand: HOST, maxOperands: 1 }),
  cat: (args: string[]) => noDevices(args) && args.some(word => !word.startsWith('-')),
  grep: noDevices,
  ls: anyArgs,
  pwd: anyArgs,
  whoami: anyArgs,
  date,
  uptime: anyArgs,
  df: anyArgs,
  du: anyArgs,
  ps: anyArgs,
  top,
  // Names only: `name=value` sets a value; -f loads settings from a file.
  sysctl: flagsOnly({
    flags: 'aAbdehiNnoqtTWx',
    operand: /^[A-Za-z0-9_.%-]+$/,
    maxOperands: 256,
  }),
  pfctl,
  service,
  xmllint,
};

/**
 * True if `command` is a single simple command that only shows state.
 * Conservative: false for anything not explicitly recognized.
 */
export function isReadOnlyCommand(command: string): boolean {
  const words = parseSimpleCommand(command);
  if (!words) return false;
  const binary = words.shift();
  if (!binary || !Object.prototype.hasOwnProperty.call(VALIDATORS, binary)) return false;
  return VALIDATORS[binary](words);
}
