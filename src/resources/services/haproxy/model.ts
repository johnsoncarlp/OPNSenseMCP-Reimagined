// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// How the tools' ACLs and actions are stored in the os-haproxy model. OPNsense
// ignores fields it does not know and still answers "saved", so everything
// written here must exist in the plugin's HAProxy.xml.

/** Tool names for the Host header conditions; the model calls them hdr*. */
const HOST: Record<string, string> = {
  hdr_host: 'hdr', hdr_host_beg: 'hdr_beg', hdr_host_end: 'hdr_end', hdr_host_sub: 'hdr_sub', hdr_host_reg: 'hdr_reg',
};
/** HAProxy conditions without an option in the plugin: written as a custom ACL. */
const CUSTOM = new Set(['url', 'url_beg', 'url_end', 'url_sub', 'url_reg', 'method']);
/** Conditions that take no value. */
const NO_VALUE = new Set(['src_is_local', 'ssl_fc', 'ssl_c_verify']);
/** HAProxy needs more than a value for these. */
const BACKEND_CONDITIONS = new Set(['connslots', 'queue']);

/** The model fields for a condition: each expression keeps its value in a field of its own. */
export function aclMatchFields(expression: string, value: string): Record<string, string> {
  if (BACKEND_CONDITIONS.has(expression)) {
    throw new Error(`OPNsense has no "${expression}" condition. Use expression custom_acl with the full HAProxy condition, such as "${expression}(<backend>) gt 10"`);
  }
  if (expression === 'ssl_c_used') return { expression: 'custom_acl', custom_acl: 'ssl_c_used' };
  if (CUSTOM.has(expression)) return { expression: 'custom_acl', custom_acl: `${expression} ${value}` };
  if (NO_VALUE.has(expression)) return { expression };
  if (expression === 'src_port') return { expression, src_port: value, src_port_comparison: 'eq' };
  const field = HOST[expression] ?? expression;
  return { expression: field, [field]: value };
}

/** Tool names that HAProxy spells differently. */
const ACTION_ALIASES: Record<string, string> = {
  redirect: 'http-request_redirect',
  add_header: 'http-request_add-header',
  set_header: 'http-request_set-header',
  del_header: 'http-request_del-header',
  replace_header: 'http-request_replace-header',
  replace_value: 'http-request_replace-value',
};
const VALUE_OPTIONAL = new Set(['http-request_deny', 'http-request_tarpit', 'http-request_auth',
  'tcp-request_content_accept', 'tcp-request_content_reject']);

/** `name rest` */
function twoParts(type: string, value: string, what: string): [string, string] {
  const m = /^(\S+)\s+(\S.*)$/.exec(value.trim());
  if (!m) throw new Error(`${type} needs a value of the form "${what}"`);
  return [m[1], m[2]];
}

/**
 * The model fields for an action other than use_backend and use-server.
 * Up to os-haproxy 4 an action is one type with fields of its own
 * (`http-request_deny`); from 5.0 on it is a type, an action and an option
 * (`http-request`, `deny`, ...). The option texts are those the plugin's own
 * migration (M5_0_0) writes.
 */
export function actionFields(toolType: string, value: string | undefined, split: boolean): Record<string, string> {
  const type = ACTION_ALIASES[toolType] ?? toolType;
  const v = value?.trim() ?? '';
  if (!v && !VALUE_OPTIONAL.has(type)) throw new Error(`Value is required for a ${toolType} action`);
  const cut = type.indexOf('_');
  const [family, action] = [type.slice(0, cut), type.slice(cut + 1)];
  const prefix = family.replace('-', '_');

  if (action === 'track-sc') return { type: 'custom', custom: `http-request track-sc0 ${v}` };
  if (action === 'capture') return { type: 'custom', custom: `http-request capture ${v}` };

  let option = v;
  let old: Record<string, string> = {};
  const key = `${prefix}_${action.replace(/-/g, '_')}`;
  switch (action) {
    case 'add-header':
    case 'set-header': {
      const [name, content] = twoParts(toolType, v, '<header> <content>');
      old = { [`${key}_name`]: name, [`${key}_content`]: content };
      break;
    }
    case 'replace-header':
    case 'replace-value': {
      const [name, regex] = twoParts(toolType, v, '<header> <regex> <replacement>');
      old = { [`${key}_name`]: name, [`${key}_regex`]: regex };
      break;
    }
    case 'del-header':
      old = { [`${key}_name`]: v };
      break;
    case 'set-var': {
      const m = /^\(?(proc|sess|txn|req|res)\.([\w.]+)\)?\s+(\S.*)$/.exec(v);
      if (!m) throw new Error(`${toolType} needs a value of the form "<proc|sess|txn|req|res>.<name> <expression>"`);
      option = `(${m[1]}.${m[2]}) ${m[3]}`;
      old = { [`${key}_scope`]: m[1], [`${key}_name`]: m[2], [`${key}_expr`]: m[3] };
      break;
    }
    case 'auth': {
      const realm = v.replace(/^realm\s+/, '');
      option = realm && `realm ${realm}`;
      old = { [key]: realm };
      break;
    }
    case 'redirect':
    case 'inspect-delay':
      old = { [key]: v };
      break;
    default:   // deny, tarpit, content_accept, content_reject
      if (v && !split) throw new Error(`On this OPNsense release a ${toolType} action takes no value`);
  }
  return split ? { type: family, [`${prefix}_action`]: action, [`${prefix}_option`]: option } : { type, ...old };
}

/** "if a and b", "unless a or b": the ACL names and how they combine. `test` only when the condition says it. */
export function parseCondition(condition: string): { test?: 'if' | 'unless'; names: string[]; join: 'and' | 'or' } {
  const m = /^(if|unless)\s+(\S.*)$/.exec(condition.trim());
  const words = (m ? m[2] : condition).trim().split(/\s+/);
  const joins = new Set(words.filter(w => /^(and|or|\|\|)$/i.test(w)).map(w => (/^and$/i.test(w) ? 'and' : 'or')));
  const names = words.filter(w => !/^(and|or|\|\|)$/i.test(w));
  if (names.length === 0 || joins.size > 1 || names.some(n => /[!{}()]/.test(n)) || (joins.has('or') && words.length !== names.length * 2 - 1)) {
    throw new Error(`Cannot store the condition "${condition}": OPNsense combines ACLs with all "and" or all "or", and negates in the ACL itself (negate)`);
  }
  return { test: m?.[1] as 'if' | 'unless' | undefined, names, join: joins.has('or') ? 'or' : 'and' };
}
