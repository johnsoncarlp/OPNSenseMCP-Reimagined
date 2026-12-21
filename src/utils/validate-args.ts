// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Checks a tool call's arguments against the tool's inputSchema before its
 * handler runs (#121). Covers the JSON Schema keywords the tools use: type,
 * properties, required, enum, items and additionalProperties.
 *
 * Models often send "5" for 5 or true for "1", so a value that can only mean
 * one thing is converted; anything else is refused with a message that names
 * the argument. The messages never repeat a value unless it was to come from a
 * fixed list: arguments can be passwords or keys.
 */
import { flag } from './flag.js';

interface Schema {
  type?: string;
  properties?: Record<string, Schema>;
  required?: string[];
  enum?: unknown[];
  items?: Schema;
  additionalProperties?: boolean;
}

export interface CheckedArgs {
  /** The arguments, converted to the types the schema declares. */
  args: Record<string, unknown>;
  /** What is wrong, one message per problem. Empty: the call can run. */
  errors: string[];
  /** Arguments the tool does not have, e.g. "limt" or "servers[0].prot". */
  unknown: string[];
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const kind = (v: unknown): string => (v === null ? 'null' : Array.isArray(v) ? 'a list' : isObject(v) ? 'an object' : `a ${typeof v}`);
const EXPECTED: Record<string, string> = {
  string: 'text', number: 'a number', boolean: 'true or false', array: 'a list', object: 'an object',
};

/** The object or list in `text` when it is JSON for one, else undefined. */
function fromJson(text: string): unknown {
  if (!/^\s*[[{]/.test(text)) return undefined;
  try { return JSON.parse(text); } catch { return undefined; }
}

export function checkArgs(schema: Schema, input: Record<string, unknown>): CheckedArgs {
  const errors: string[] = [];
  const unknown: string[] = [];

  function object(s: Schema, value: Record<string, unknown>, prefix: string): Record<string, unknown> {
    // Without declared properties the object is free-form (macro parameters, IaC properties).
    if (!s.properties) {
      if (prefix === '') unknown.push(...Object.keys(value));
      return value;
    }
    const props = s.properties;
    const required = s.required ?? [];
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value)) {
      const name = prefix + key;
      if (!Object.hasOwn(props, key)) {
        if (s.additionalProperties !== true) unknown.push(name);
        out[key] = v;
      } else if (v !== null && v !== undefined) {
        out[key] = convert(props[key], v, name, required.includes(key));
      }   // null: not given
    }
    for (const key of required) {
      if (value[key] === undefined || value[key] === null) errors.push(`${prefix}${key} is required`);
    }
    return out;
  }

  function convert(s: Schema, v: unknown, name: string, required: boolean, inList = false): unknown {
    const refuse = (got = kind(v)): unknown => {
      errors.push(`${name} must be ${EXPECTED[s.type ?? ''] ?? s.type}, got ${got}`);
      return v;
    };
    // An empty optional value means "not set" to some tools and "clear it" to others: the handler decides.
    if (v === '' && !required && s.type !== 'array' && s.type !== 'object' && s.type !== 'boolean') return v;

    switch (s.type) {
      case 'string': {
        if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') return refuse();
        return s.enum ? oneOf(s.enum, v, name) : String(v);
      }
      case 'number': {
        const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v;
        return typeof n === 'number' && Number.isFinite(n) ? n : refuse(typeof v === 'string' ? 'text that is not a number' : undefined);
      }
      case 'boolean': {
        if (typeof v === 'object') return refuse();
        const yes = flag(v, '1');
        return yes === flag(v, '0') ? yes === '1' : refuse(typeof v === 'string' ? 'other text' : undefined);
      }
      case 'array': {
        let list = typeof v === 'string' ? fromJson(v) ?? v : v;
        // One value for a list of texts. Not "a,b": that could be one item or two. Nor inside
        // another list: gateway tiers ["A", "B"] could be two tiers or one tier of two.
        if (!inList && s.items?.type === 'string' && (typeof list === 'number' || (typeof list === 'string' && list !== '' && !/[,\n]/.test(list)))) {
          list = [list];
        }
        if (!Array.isArray(list)) return refuse();
        const items = s.items;
        return items ? list.map((item, i) => convert(items, item, `${name}[${i}]`, true, true)) : list;
      }
      case 'object': {
        const o = typeof v === 'string' ? fromJson(v) : v;
        return isObject(o) ? object(s, o, `${name}.`) : refuse();
      }
      default:
        return v;
    }
  }

  function oneOf(values: unknown[], v: unknown, name: string): unknown {
    if (values.includes(v)) return v;
    const text = String(v).trim();
    const hits = values.filter(x => String(x).toLowerCase() === text.toLowerCase());
    if (hits.length === 1) return hits[0];
    // true/false for "1"/"0"
    if (values.length === 2 && values.includes('0') && values.includes('1') && flag(v, '1') === flag(v, '0')) return flag(v, '0');
    errors.push(`${name} must be one of ${values.map(x => JSON.stringify(x)).join(', ')}, got ${JSON.stringify(text.slice(0, 60))}`);
    return v;
  }

  return { args: object(schema, input, ''), errors, unknown };
}
