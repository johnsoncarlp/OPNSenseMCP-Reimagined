#!/usr/bin/env -S npx tsx
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson
/**
 * OPNsense API audit: which endpoints does this server call, and which
 * OPNsense releases actually serve them?
 *
 *   npx tsx scripts/api-audit/audit.ts [--cache DIR] [--fetch] [--check] [--json FILE]
 *
 * 1. Clones opnsense/core and opnsense/plugins (bare) into the cache dir
 *    (default ~/.cache/opnsense-api-audit), or updates them with --fetch.
 * 2. For every release tag from 19.7 on (point releases included), lists the
 *    API actions: <module>/<controller>/<action>, with actions inherited from
 *    base controllers resolved (reconfigure, get, set, searchItem, ...).
 * 3. Collects every API path literal in the modules reachable from
 *    src/index.ts and reports each one as
 *      core    first..last core release that has it
 *      plugin  only provided by a plugin (net/haproxy, ...)
 *      moved   was in core, now only in a plugin
 *      dead    in no core or plugin release at all
 * 4. --check exits 1 if a dead or moved endpoint is not listed in
 *    scripts/api-audit/known-issues.json, so CI can stop new ones.
 *
 * It only reads: git grep over the cached repos, and grep over src/. It never
 * contacts a firewall. Use the result to set `requires` on the
 * tools in src/features/.
 */
import { execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CTRL = 'src/opnsense/mvc/app/controllers/OPNsense/';
const FIRST_RELEASE: [number, number, number] = [19, 7, 0];
const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../..');

type Status = 'core' | 'plugin' | 'moved' | 'dead';

// ---------- args ----------
const args = process.argv.slice(2);
const flag = (f: string) => args.includes(f);
const opt = (f: string) => { const i = args.indexOf(f); return i >= 0 ? args[i + 1] : undefined; };
const cacheDir = path.resolve(opt('--cache') ?? path.join(os.homedir(), '.cache', 'opnsense-api-audit'));

// ---------- OPNsense side ----------
function git(repo: string, ...a: string[]): string {
  return execFileSync('git', ['-C', repo, ...a], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
}

function ensureRepo(name: string): string {
  const dir = path.join(cacheDir, `${name}.git`);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(cacheDir, { recursive: true });
    console.error(`cloning opnsense/${name} into ${dir} ...`);
    execFileSync('git', ['clone', '--quiet', '--bare', `https://github.com/opnsense/${name}.git`, dir], { stdio: 'inherit' });
  } else if (flag('--fetch')) {
    execFileSync('git', ['-C', dir, 'fetch', '--quiet', '--tags', '--force'], { stdio: 'inherit' });
  }
  return dir;
}

const verKey = (t: string) => { const p = t.split('.').map(Number); return [p[0], p[1], p[2] ?? 0]; };
const cmpVer = (a: string, b: string) => { const x = verKey(a), y = verKey(b); return x[0] - y[0] || x[1] - y[1] || x[2] - y[2]; };

function releaseTags(repo: string): string[] {
  return git(repo, 'tag').split('\n')
    .filter(t => /^\d{2}\.\d{1,2}(\.\d+)?$/.test(t))
    .filter(t => cmpVer(t, FIRST_RELEASE.join('.')) >= 0)
    .sort(cmpVer);
}

/** Stands for any action: a controller that answers through __call has no list of them (diagnostics/log/<module>/<name>). */
const ANY = '*';

interface Cls { file: string; name: string; parent: string; actions: Set<string> }

function parseClasses(repo: string, tag: string, pathspecs: string[]): Map<string, Cls> {
  let out = '';
  try {
    out = git(repo, 'grep', '-n', '-E', String.raw`^\s*(abstract\s+)?class\s+\w+|function\s+(\w+Action|__call)\s*\(`, tag, '--', ...pathspecs);
  } catch { /* git grep exits 1 when nothing matches */ }
  const classes = new Map<string, Cls>();
  for (const line of out.split('\n')) {
    if (!line) continue;
    const [, file, , ...rest] = line.split(':');
    const text = rest.join(':');
    const c = text.match(/class\s+(\w+)(?:\s+extends\s+([\\\w]+))?/);
    if (c && !text.trimStart().startsWith('//')) {
      classes.set(file, { file, name: c[1], parent: (c[2] ?? '').split('\\').pop()!, actions: new Set() });
      continue;
    }
    const a = text.match(/function\s+(\w+)Action\s*\(/);
    if (a && classes.has(file)) classes.get(file)!.actions.add(a[1].toLowerCase());
    // Not in Base/: there __call only answers "not found".
    if (/function\s+__call\s*\(/.test(text) && classes.has(file) && !file.includes('/Base/')) classes.get(file)!.actions.add(ANY);
  }
  return classes;
}

/** Parent by short name: same directory (namespace) first, then Base, then anywhere. */
function parentOf(c: Cls, classes: Map<string, Cls>): Cls | undefined {
  if (!c.parent) return undefined;
  const dir = path.dirname(c.file);
  const cands = [...classes.values()].filter(x => x.name === c.parent);
  return cands.find(x => path.dirname(x.file) === dir) ?? cands.find(x => x.file.includes('/Base/')) ?? cands[0];
}

function allActions(c: Cls, classes: Map<string, Cls>, depth = 0): Set<string> {
  const p = depth < 10 ? parentOf(c, classes) : undefined;
  return new Set([...c.actions, ...(p ? allActions(p, classes, depth + 1) : [])]);
}

const snake = (s: string) => s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
const norm = (s: string) => s.replace(/_/g, '').toLowerCase();

function endpoints(classes: Map<string, Cls>, only?: Map<string, Cls>): Map<string, string> {
  const eps = new Map<string, string>();   // endpoint -> file
  for (const c of (only ?? classes).values()) {
    const m = c.file.match(/\/OPNsense\/(\w+)\/Api\/(\w+)Controller\.php$/);
    if (!m) continue;
    const mod = m[1].toLowerCase(), ctl = norm(snake(m[2]));
    for (const a of allActions(c, classes)) eps.set(`${mod}/${ctl}/${norm(a)}`, c.file);
  }
  return eps;
}

interface ApiIndex { core: Record<string, string[]>; plugins: Record<string, Record<string, string>> }

function buildIndex(core: string, plugins: string): ApiIndex {
  const ctags = releaseTags(core), ptags = releaseTags(plugins);
  const cacheFile = path.join(cacheDir, `index-v2-${ctags.at(-1)}-${ptags.at(-1)}.json`);
  if (fs.existsSync(cacheFile)) return JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
  console.error(`indexing ${ctags.length} core and ${ptags.length} plugin release tags ...`);
  const idx: ApiIndex = { core: {}, plugins: {} };
  const coreClasses = new Map<string, Map<string, Cls>>();
  for (const t of ctags) {
    const cls = parseClasses(core, t, [CTRL + '*/Api/*.php', CTRL + 'Base/*.php']);
    coreClasses.set(t, cls);
    idx.core[t] = [...endpoints(cls).keys()].sort();
  }
  let base = new Map<string, Cls>();
  for (const t of ptags) {
    if (coreClasses.has(t)) base = new Map([...coreClasses.get(t)!].filter(([k]) => k.includes('/Base/')));
    const pl = parseClasses(plugins, t, ['*/' + CTRL + '*/Api/*.php']);
    const merged = new Map([...base, ...pl]);
    const eps: Record<string, string> = {};
    for (const [ep, file] of endpoints(merged, pl)) eps[ep] = file.split('/').slice(0, 2).join('/');
    idx.plugins[t] = eps;
  }
  fs.writeFileSync(cacheFile, JSON.stringify(idx));
  return idx;
}

// ---------- MCP side ----------
function reachableFiles(entry: string): string[] {
  const seen = new Set<string>(); const stack = [entry];
  const importRe = /(?:import|export)[^'"]*?from\s+['"](\.[^'"]+)['"]|import\s+['"](\.[^'"]+)['"]|import\(\s*['"](\.[^'"]+)['"]/g;
  while (stack.length) {
    const f = stack.pop()!;
    if (seen.has(f) || !fs.existsSync(f)) continue;
    seen.add(f);
    for (const m of fs.readFileSync(f, 'utf8').matchAll(importRe)) {
      const rel = m[1] ?? m[2] ?? m[3];
      const p = path.normalize(path.join(path.dirname(f), rel));
      for (const cand of [p.replace(/\.js$/, '.ts'), p + '.ts', path.join(p, 'index.ts')]) {
        if (fs.existsSync(cand) && fs.statSync(cand).isFile()) { stack.push(cand); break; }
      }
    }
  }
  return [...seen].sort();
}

interface Use { endpoint: string; literal: string; where: string }

function apiUses(files: string[]): Use[] {
  const lit = /[`'"](\/?(?:api\/)?[a-z0-9]+\/[a-z_0-9]+\/(?:[A-Za-z_0-9]+|\$\{\w+\})(?:[/?][^`'"\s]*)?)[`'"]/g;
  const notApi = /^\/?(usr|var|etc|tmp|conf|dev|sbin|bin|root|home|cf|boot|proc|lib)\//;
  const uses: Use[] = [];
  for (const f of files) {
    fs.readFileSync(f, 'utf8').split('\n').forEach((line, i) => {
      const t = line.trim();
      if (t.startsWith('//') || t.startsWith('*')) return;
      for (const m of line.matchAll(lit)) {
        const p = m[1];
        if (notApi.test(p)) continue;
        const segs = p.split('?')[0].replace(/^\/+/, '').replace(/^api\//, '').replace(/\$\{[^}]*\}/g, 'X').split('/');
        // An action from a variable can only be checked on a controller that takes any (see classify).
        if (/^\/?(?:api\/)?[^/]+\/[^/]+\/\$\{/.test(p)) segs[2] = ANY;
        uses.push({ endpoint: segs.slice(0, 3).map(norm).join('/'), literal: p, where: `${path.relative(REPO_ROOT, f)}:${i + 1}` });
      }
    });
  }
  return uses;
}

// ---------- classify + report ----------
interface Finding { endpoint: string; status: Status; core?: [string, string]; plugin?: string; where: string[] }

function classify(idx: ApiIndex, uses: Use[]): Finding[] {
  const coreTags = Object.keys(idx.core); const latest = coreTags.at(-1)!;
  const pluginTags = Object.keys(idx.plugins);
  const byEp = new Map<string, string[]>();
  for (const u of uses) byEp.set(u.endpoint, [...(byEp.get(u.endpoint) ?? []), u.where]);
  const out: Finding[] = [];
  for (const [ep, where] of [...byEp].sort()) {
    const any = ep.replace(/[^/]*$/, ANY);
    const takesAny = coreTags.some(t => idx.core[t].includes(any)) || pluginTags.some(t => any in idx.plugins[t]);
    if (ep === any && !takesAny) continue;
    const inCore = coreTags.filter(t => idx.core[t].includes(ep) || idx.core[t].includes(any));
    const pTag = [...pluginTags].reverse().find(t => ep in idx.plugins[t] || any in idx.plugins[t]);
    const plugin = pTag ? idx.plugins[pTag][ep] ?? idx.plugins[pTag][any] : undefined;
    const core: [string, string] | undefined = inCore.length ? [inCore[0], inCore.at(-1)!] : undefined;
    const status: Status = core && core[1] === latest ? 'core' : core && plugin ? 'moved' : plugin ? 'plugin' : core ? 'moved' : 'dead';
    out.push({ endpoint: ep, status, core, plugin, where });
  }
  return out;
}

function main() {
  const core = ensureRepo('core'), plugins = ensureRepo('plugins');
  const idx = buildIndex(core, plugins);
  const files = reachableFiles(path.join(REPO_ROOT, 'src/index.ts'));
  const findings = classify(idx, apiUses(files));
  const latest = Object.keys(idx.core).at(-1);

  const order: Status[] = ['dead', 'moved', 'plugin', 'core'];
  console.log(`OPNsense API audit: ${findings.length} endpoints in ${files.length} reachable modules, ` +
    `checked against core ${Object.keys(idx.core)[0]}..${latest}\n`);
  for (const s of order) {
    const group = findings.filter(f => f.status === s);
    console.log(`## ${s} (${group.length})`);
    for (const f of group) {
      const range = f.core ? `core ${f.core[0]}..${f.core[1]}` : '';
      const pl = f.plugin ? `plugin ${f.plugin}` : '';
      console.log(`  ${f.endpoint.padEnd(44)} ${[range, pl].filter(Boolean).join(', ').padEnd(36)} ${f.where[0]}` +
        (f.where.length > 1 ? ` (+${f.where.length - 1})` : ''));
    }
    console.log('');
  }
  const jsonOut = opt('--json');
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(findings, null, 2));

  if (flag('--check')) {
    const knownFile = path.join(REPO_ROOT, 'scripts/api-audit/known-issues.json');
    const known: Record<string, string> = fs.existsSync(knownFile) ? JSON.parse(fs.readFileSync(knownFile, 'utf8')) : {};
    const bad = findings.filter(f => (f.status === 'dead' || f.status === 'moved') && !(f.endpoint in known));
    if (bad.length) {
      console.error(`--check: ${bad.length} endpoint(s) missing from the latest release and not in known-issues.json:`);
      for (const f of bad) console.error(`  ${f.endpoint}  ${f.where.join(', ')}`);
      process.exit(1);
    }
    console.error('--check: ok');
  }
}

main();
