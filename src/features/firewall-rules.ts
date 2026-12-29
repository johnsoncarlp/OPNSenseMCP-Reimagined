// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Firewall rules, presets and rule order.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { strictFlag } from '../utils/flag.js';
import { FirewallCategoryResource } from '../resources/firewall/category.js';
import { FirewallRuleResource, type RulePlace } from '../resources/firewall/rule.js';
import { MAX_SEQUENCE } from '../resources/firewall/rule-move.js';
import { RuleOrderResource, type OrderedRule } from '../resources/firewall/rule-order.js';
import { defineFeature, required } from './define.js';

const ADDRESS_FAMILIES: Record<string, string> = {
  inet: 'IPv4 only (inet)',
  inet6: 'IPv6 only (inet6)',
  inet46: 'IPv4 and IPv6 (inet46)',
};

/** The `ipprotocol` argument, or undefined if not given. Anything unknown is an error, not a fallback to IPv4. */
function ipProtocolArg(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || !Object.hasOwn(ADDRESS_FAMILIES, value)) {
    throw new Error(`ipprotocol must be inet, inet6 or inet46, got ${JSON.stringify(value)}`);
  }
  return value;
}

/** Result line saying which addresses a rule can match. */
function addressFamilyLine(ipprotocol: string | undefined): string {
  return `Address family: ${ADDRESS_FAMILIES[ipprotocol ?? ''] ?? 'unknown (could not be read)'}`;
}

/** The `sequence` argument as OPNsense stores it, or undefined if not given. */
function sequenceArg(value: unknown): string | undefined {
  if (value === undefined || value === '') return undefined;
  if (!Number.isInteger(value) || (value as number) < 1 || (value as number) > MAX_SEQUENCE) {
    throw new Error(`sequence must be a whole number from 1 to ${MAX_SEQUENCE}`);
  }
  return String(value);
}

/**
 * The interfaces to store: names joined by commas, '' for a floating rule on
 * every interface, undefined when neither argument is given. A rule on every
 * interface has to be asked for: a forgotten interface must not become one.
 */
function interfacesArg(args: Record<string, unknown>): string | undefined {
  const names = (args.interface as string[] | undefined)?.map(n => n.trim());
  if (names && (!names.length || names.some(n => !n || n.includes(',')))) {
    throw new Error('interface must be one or more interface names. For a rule on every interface, leave it out and set floating to true.');
  }
  if (args.floating === true) {
    if (names?.length === 1) {
      throw new Error('OPNsense has no floating rule on one interface. Leave out floating for a rule on that interface, give several interfaces, or leave out interface for a floating rule on all of them.');
    }
    return names?.join(',') ?? '';
  }
  if (args.floating === false && names?.length !== 1) {
    throw new Error('A rule that is not floating is on exactly one interface or interface group: name it in interface.');
  }
  return names?.join(',');
}

/** Categories as one text for the resource; [] takes them all off. */
function categoriesArg(value: unknown): string | undefined {
  return (value as string[] | undefined)?.join(',');
}

/** Result line saying where OPNsense evaluates a rule, as read back; '' if that is not known. */
function placeLine(place: RulePlace | null): string {
  if (!place) return '';
  const on = place.interfaces.length ? place.interfaces.join(', ') : 'every interface';
  const tier = place.tier === 'not applied' ? 'not applied, because its interfaces do not exist' : `${place.tier} tier`;
  return `\nPlace: ${tier}, sequence ${place.sequence}, on ${on}. Floating rules come first, then those on an interface group, then those on one interface; within a tier the lowest sequence comes first.`;
}

const INTERFACE_ARG = { type: 'array', items: { type: 'string' }, description: 'Interface, by identifier (opt1) or description. Several interfaces make a floating rule' };
const FLOATING = 'Floating rules are evaluated before those on an interface group or on one interface.';
const QUICK_ARG = 'true: the first rule that matches decides. false: a later rule that matches overrides it';
const DIRECTION = 'Traffic direction, seen from the firewall. any needs OPNsense 26.1';
const SEQUENCE = `Place within the tier, 1-${MAX_SEQUENCE}, lowest first; see list_firewall_rule_order`;

/** Enabled rules of the classic rules page, or why they could not be read. */
async function classicRules(order: RuleOrderResource): Promise<OrderedRule[] | string> {
  try {
    return await order.classic();
  } catch (error: any) {
    return String(error.message);
  }
}

/** What the list before it leaves out. Nothing when there is nothing. */
function classicNote(classic: OrderedRule[] | string, matching = false): { type: 'text'; text: string }[] {
  if (typeof classic === 'string') {
    return [{ type: 'text', text: `NOT COMPLETE: there may be more rules on the classic rules page (Firewall: Rules); reading them failed: ${classic}` }];
  }
  if (!classic.length) return [];
  const lines = classic.slice(0, 50).map(r => `- ${r.action} ${r.direction} on ${r.interface || 'any interface'}: ${r.source || 'any'} -> ${r.destination || 'any'}${r.port ? ` port ${r.port}` : ''} "${r.description}"`);
  return [{ type: 'text', text: [
    `NOT in the list above: ${classic.length} enabled${matching ? ' matching' : ''} rule(s) of the classic rules page (Firewall: Rules). This server cannot edit them; list_firewall_rule_order shows where they are evaluated. Disabled ones are not shown.`,
    ...lines, ...(classic.length > lines.length ? [`... and ${classic.length - lines.length} more`] : []),
  ].join('\n') }];
}

export default defineFeature({
  name: 'firewall-rules',
  title: 'Firewall rules',
  plugins: {
    // Served the MVC filter API from 20.1.3 until it moved into core in 24.1.
    'os-firewall': '/firewall/filter/get',
  },
  resources: ({ client }) => ({
    rules: new FirewallRuleResource(client),
    ruleOrder: new RuleOrderResource(client),
    categories: new FirewallCategoryResource(client),
  }),
  tools: [
    {
      name: 'list_firewall_rules',
      description: 'List the firewall rules of the rules page that the API edits (Firewall: Rules [new], Automation on older releases). Says how many enabled rules of the classic rules page there are besides; list_firewall_rule_order shows both kinds.',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },  // firewall/filter in core
      handler: async ({ res }) => {
        const rules = await res.rules.list();
        return {
          content: [
            { type: 'text', text: JSON.stringify(rules, null, 2) },
            ...classicNote(await classicRules(res.ruleOrder)),
          ]
        };
      },
    },
    {
      name: 'get_firewall_rule',
      description: 'Get one firewall rule: the values that are set. raw also lists every value each field could have (about 1,000 lines).',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Firewall rule UUID' },
          raw: { type: 'boolean', description: "OPNsense's whole model, for debugging" }
        },
        required: ['uuid']
      },
      writes: 'none',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },  // firewall/filter in core
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }
        const rule = await res.rules.get(args.uuid as string);
        if (!rule) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            `Firewall rule ${args.uuid} not found`
          );
        }
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(args.raw ? rule : FirewallRuleResource.selected(rule), null, 2)
          }]
        };
      },
    },
    {
      name: 'create_firewall_rule',
      description: 'Create a new firewall rule. The answer says in which tier it is evaluated: floating, interface group or interface.',
      inputSchema: {
        type: 'object',
        properties: {
          action: { type: 'string', description: 'Rule action (pass/block/reject)', enum: ['pass', 'block', 'reject'] },
          interface: INTERFACE_ARG,
          floating: { type: 'boolean', description: `true without interface: a floating rule on every interface. ${FLOATING}` },
          direction: { type: 'string', description: DIRECTION, enum: ['in', 'out', 'any'] },
          quick: { type: 'boolean', description: QUICK_ARG, default: true },
          sequence: { type: 'number', description: `${SEQUENCE}. Left out: at the end` },
          ipprotocol: { type: 'string', description: 'Address family the rule matches: inet (IPv4 only), inet6 (IPv6 only) or inet46 (both)', enum: ['inet', 'inet6', 'inet46'], default: 'inet' },
          protocol: { type: 'string', description: 'Protocol (any/tcp/udp/icmp)' },
          source: { type: 'string', description: 'Source address/network or "any"' },
          sourcePort: { type: 'string', description: 'Source port (for TCP/UDP)' },
          sourceNot: { type: 'boolean', description: 'Invert the source match: match anything that is NOT `source`', default: false },
          destination: { type: 'string', description: 'Destination address/network or "any"' },
          destinationNot: { type: 'boolean', description: 'Invert the destination match: match anything that is NOT `destination`. E.g. destination=<alias of all local networks> + destinationNot=true means "to the Internet"', default: false },
          destinationPort: { type: 'string', description: 'Destination port (for TCP/UDP)' },
          description: { type: 'string', description: 'Rule description' },
          categories: { type: 'array', items: { type: 'string' }, description: 'Names of existing categories; see list_firewall_categories' },
          enabled: { type: 'boolean', description: 'Enable rule', default: true }
        },
        required: ['action', 'direction', 'protocol', 'source', 'destination']
      },
      writes: 'firewall',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },  // firewall/filter in core
      handler: async ({ res, args }) => {
        if (!args || !args.action || !args.direction ||
            !args.protocol || !args.source || !args.destination) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'action, direction, protocol, source, and destination are required'
          );
        }

        try {
          const ipprotocol = ipProtocolArg(args.ipprotocol);
          const interfaces = interfacesArg(args);
          if (interfaces === undefined) throw new Error('interface is required, or floating: true for a rule on every interface');
          const result = await res.rules.create({
            // Booleans arrive as "false"/"0" as often as false; truthiness
            // would turn "false" into negation on.
            enabled: args.enabled === undefined ? '1' : strictFlag(args.enabled, 'enabled'),
            action: args.action as string,
            interface: interfaces,
            direction: args.direction as string,
            quick: args.quick === undefined ? '1' : strictFlag(args.quick, 'quick'),
            sequence: sequenceArg(args.sequence),
            categories: categoriesArg(args.categories),
            ipprotocol: ipprotocol ?? 'inet',  // Default to IPv4
            protocol: args.protocol as string,
            source_net: args.source as string,
            source_not: args.sourceNot === undefined ? '0' : strictFlag(args.sourceNot, 'sourceNot'),
            source_port: args.sourcePort as string || '',
            destination_net: args.destination as string,
            destination_not: args.destinationNot === undefined ? '0' : strictFlag(args.destinationNot, 'destinationNot'),
            destination_port: args.destinationPort as string || '',
            description: args.description as string || ''
          });

          return {
            content: [{
              type: 'text',
              text: `Successfully created firewall rule with UUID: ${result.uuid}\n${addressFamilyLine(ipprotocol ?? 'inet')}` +
                (ipprotocol ? '' : ', the default: IPv6 traffic does not match this rule. Set ipprotocol to inet6 or inet46 to match it.') +
                placeLine(await res.rules.place(result.uuid))
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'create_firewall_preset',
      description: 'Create a firewall rule from a preset; allow-web creates two, for ports 80 and 443',
      inputSchema: {
        type: 'object',
        properties: {
          preset: { 
            type: 'string', 
            description: 'Preset name', 
            enum: ['allow-web', 'allow-ssh', 'block-all'] 
          },
          interface: { type: 'string', description: 'Interface, by identifier (opt1) or description' },
          source: { type: 'string', description: 'Source override (optional)' },
          destination: { type: 'string', description: 'Destination override (optional)' },
          description: { type: 'string', description: 'Description override (optional)' }
        },
        required: ['preset', 'interface']
      },
      writes: 'firewall',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },  // firewall/filter in core
      handler: async ({ res, args }) => {
        if (!args || !args.preset || !args.interface) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'preset and interface parameters are required'
          );
        }

        try {
          const presetRules = res.rules.createPreset(
            args.preset as string,
            {
              source: args.source,
              destination: args.destination,
              description: args.description
            }
          );

          const lines: string[] = [];
          for (const rule of presetRules) {
            try {
              const result = await res.rules.create({ ...rule, interface: args.interface as string } as any);
              lines.push(`Successfully created ${args.preset} firewall rule with UUID: ${result.uuid}\n${addressFamilyLine(rule.ipprotocol)}${placeLine(await res.rules.place(result.uuid))}`);
            } catch (error: any) {
              throw new Error([error.message, ...lines.map(l => `Before that: ${l}`)].join('\n'));
            }
          }

          return { content: [{ type: 'text', text: lines.join('\n') }] };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'update_firewall_rule',
      description: 'Update a firewall rule: only what is given changes. To place it before another rule, move_firewall_rule is easier than sequence.',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Firewall rule UUID' },
          enabled: { type: 'boolean', description: 'Enable/disable rule' },
          description: { type: 'string', description: 'New description' },
          interface: INTERFACE_ARG,
          floating: { type: 'boolean', description: `true without interface: the rule applies to every interface from now on. ${FLOATING}` },
          direction: { type: 'string', description: DIRECTION, enum: ['in', 'out', 'any'] },
          quick: { type: 'boolean', description: QUICK_ARG },
          sequence: { type: 'number', description: SEQUENCE },
          categories: { type: 'array', items: { type: 'string' }, description: 'Names of existing categories, replacing the present ones; [] removes them all' },
          source: { type: 'string', description: 'New source' },
          destination: { type: 'string', description: 'New destination' },
          ipprotocol: { type: 'string', description: 'New address family: inet (IPv4 only), inet6 (IPv6 only) or inet46 (both)', enum: ['inet', 'inet6', 'inet46'] },
          sourceNot: { type: 'boolean', description: 'Invert the source match (NOT source)' },
          destinationNot: { type: 'boolean', description: 'Invert the destination match (NOT destination)' },
          sourcePort: { type: 'string', description: 'New source port' },
          destinationPort: { type: 'string', description: 'New destination port' },
          log: { type: 'boolean', description: 'Enable/disable logging for packets matching this rule' }
        },
        required: ['uuid']
      },
      writes: 'firewall',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },  // firewall/filter in core
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          const updates: any = {
            interface: interfacesArg(args),
            direction: args.direction || undefined,
            quick: args.quick === undefined ? undefined : strictFlag(args.quick, 'quick'),
            sequence: sequenceArg(args.sequence),
            categories: categoriesArg(args.categories),
          };

          if (args.enabled !== undefined) {
            updates.enabled = strictFlag(args.enabled, 'enabled');
          }
          if (args.description !== undefined) {
            updates.description = args.description;
          }
          if (args.source !== undefined) {
            updates.source_net = args.source;
          }
          if (args.destination !== undefined) {
            updates.destination_net = args.destination;
          }
          const ipprotocol = ipProtocolArg(args.ipprotocol);
          if (ipprotocol !== undefined) {
            updates.ipprotocol = ipprotocol;
          }
          if (args.sourceNot !== undefined) {
            updates.source_not = strictFlag(args.sourceNot, 'sourceNot');
          }
          if (args.destinationNot !== undefined) {
            updates.destination_not = strictFlag(args.destinationNot, 'destinationNot');
          }
          if (args.sourcePort !== undefined) {
            updates.source_port = args.sourcePort;
          }
          if (args.destinationPort !== undefined) {
            updates.destination_port = args.destinationPort;
          }
          if (args.log !== undefined) {
            updates.log = strictFlag(args.log, 'log');
          }

          await res.rules.update(args.uuid as string, updates);

          // The rule is saved: a failed read-back only leaves the family unknown.
          const family = ipprotocol ?? await res.rules.get(args.uuid as string)
            .then(rule => rule ? FirewallRuleResource.flattenRule(rule).ipprotocol : undefined)
            .catch(() => undefined);

          return {
            content: [{
              type: 'text',
              text: `Successfully updated firewall rule ${args.uuid}\n${addressFamilyLine(family)}${placeLine(await res.rules.place(args.uuid as string))}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'delete_firewall_rule',
      description: 'Delete a firewall rule',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Firewall rule UUID' }
        },
        required: ['uuid']
      },
      writes: 'firewall',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },  // firewall/filter in core
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          await res.rules.delete(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: `Successfully deleted firewall rule ${args.uuid}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'toggle_firewall_rule',
      description: 'Toggle firewall rule enabled/disabled',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Firewall rule UUID' }
        },
        required: ['uuid']
      },
      writes: 'firewall',
      level: 'operate',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },  // firewall/filter in core
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          await res.rules.toggle(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: `Successfully toggled firewall rule ${args.uuid}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'toggle_firewall_rule_log',
      description: 'Toggle logging on/off for a firewall rule, or set it explicitly with the "enable" argument',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Firewall rule UUID' },
          enable: { type: 'boolean', description: 'Optional: set logging explicitly (true=on, false=off). If omitted, the current state is flipped.' }
        },
        required: ['uuid']
      },
      writes: 'firewall',
      level: 'operate',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },  // firewall/filter in core
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          if (args.enable !== undefined) {
            args.enable = strictFlag(args.enable, 'enable') === '1';
            await res.rules.setLog(args.uuid as string, args.enable as boolean);
            return {
              content: [{
                type: 'text',
                text: `Successfully set logging ${args.enable ? 'on' : 'off'} for firewall rule ${args.uuid}`
              }]
            };
          }
          await res.rules.toggleLog(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: `Successfully toggled logging for firewall rule ${args.uuid}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'find_firewall_rules',
      description: 'Find firewall rules by description, on both rules pages',
      inputSchema: {
        type: 'object',
        properties: {
          description: { type: 'string', description: 'Description to search for' }
        },
        required: ['description']
      },
      writes: 'none',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },  // firewall/filter in core
      handler: async ({ res, args }) => {
        if (!args || !args.description) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'description parameter is required'
          );
        }

        try {
          const text = String(args.description);
          const rules = await res.rules.findByDescription(text);
          const classic = await classicRules(res.ruleOrder);
          return {
            content: [
              { type: 'text', text: JSON.stringify(rules, null, 2) },
              ...classicNote(Array.isArray(classic) ? classic.filter(r => r.description.toLowerCase().includes(text.toLowerCase())) : classic, true),
            ]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'list_firewall_rule_order',
      description: 'Filter rules in the order OPNsense evaluates them, with tier (automatic, floating, group, interface), sequence and pf packet counters. The tier outranks the sequence number, so a rule on an interface group beats a rule on a member interface. Use unusedOnly to find enabled rules with no hits since the ruleset was last loaded.',
      inputSchema: {
        type: 'object',
        properties: {
          interface: { type: 'string', description: 'Only rules that can apply to this interface: its own, floating ones and those of its groups. Identifier (opt6) or name' },
          unusedOnly: { type: 'boolean', description: 'Only enabled rules with 0 packets' },
          includeAutomatic: { type: 'boolean', description: 'Include automatic/system rules (default false)' }
        }
      },
      writes: 'none',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },
      json: ({ res, args }) => res.ruleOrder.list({
        interface: args.interface as string | undefined,
        unusedOnly: Boolean(args.unusedOnly),
        includeAutomatic: Boolean(args.includeAutomatic),
      }),
    },
    {
      name: 'move_firewall_rule',
      description: 'Put a firewall rule right before another one, so that it is evaluated first. Both must be in the same tier (see list_firewall_rule_order). Other rules are renumbered only when there is no room.',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'UUID of the rule to move' },
          before: { type: 'string', description: 'UUID of the rule it must come before' }
        },
        required: ['uuid', 'before']
      },
      writes: 'firewall',
      requires: { minVersion: '24.1', plugin: 'os-firewall' },
      handler: async ({ res, args, ctx }) => {
        const uuid = required(args, 'uuid');
        const before = required(args, 'before');
        try {
          const { sequence, moved, renumbered } = await res.rules.move(uuid, before);
          const text = moved
            ? ctx.writeDone(`Moved firewall rule ${uuid} before ${before}: its sequence is ${sequence}.` +
              (renumbered ? ` ${renumbered} other rule${renumbered > 1 ? 's' : ''} got a higher sequence to make room, in the same order as before.` : ''))
            : `Nothing to change: firewall rule ${uuid} already comes right before ${before} (sequence ${sequence}).`;
          return { content: [{ type: 'text', text }] };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
    {
      name: 'export_firewall_rules',
      description: 'All stored firewall rules as CSV (separated by ;), as OPNsense exports them: every field, categories by name. The file can be imported on another OPNsense. Automatic rules and those of the old rules page are not in it.',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '26.1' },
      handler: async ({ res }) => {
        const csv = await res.rules.exportCsv();
        return { content: [{ type: 'text', text: csv.trim() ? csv : 'There are no stored rules to export.' }] };
      },
    },
    {
      name: 'list_firewall_categories',
      description: 'Categories that rules, aliases and NAT rules can be labelled with. An automatic category disappears once nothing uses it.',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '21.1' },
      json: async ({ res }) => ({ categories: await res.categories.list() }),
    },
    {
      name: 'create_firewall_category',
      description: 'Create a firewall category. Put it on a rule with the categories argument of create_firewall_rule or update_firewall_rule.',
      inputSchema: {
        type: 'object',
        properties: {
          name: { type: 'string', description: 'Name, without commas' },
          color: { type: 'string', description: 'Six hex digits, such as 2e7d32' }
        },
        required: ['name']
      },
      writes: 'firewall',
      requires: { minVersion: '21.1' },
      handler: async ({ res, args, ctx }) => {
        const name = required(args, 'name');
        try {
          const made = await res.categories.create(name, args.color as string | undefined);
          return { content: [{ type: 'text', text: ctx.writeDone(`Created firewall category ${JSON.stringify(name.trim())}${'uuid' in made ? ` with UUID: ${made.uuid}` : ''}`) }] };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
    {
      name: 'delete_firewall_category',
      description: 'Delete a firewall category. OPNsense refuses while anything uses it.',
      inputSchema: {
        type: 'object',
        properties: { category: { type: 'string', description: 'Exact name or UUID' } },
        required: ['category']
      },
      writes: 'firewall',
      requires: { minVersion: '21.1' },
      handler: async ({ res, args, ctx }) => {
        const category = required(args, 'category');
        try {
          const gone = await res.categories.delete(category);
          return { content: [{ type: 'text', text: ctx.writeDone(`Deleted firewall category ${JSON.stringify(gone.name)} (${gone.uuid})`) }] };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
  ],
  mcpResources: [
    {
      uri: 'opnsense://firewall/rules',
      name: 'Firewall Rules',
      description: 'List of all firewall rules',
      read: ({ res }) => res.rules.list(),
    },
  ],
});
