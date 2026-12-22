// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// MCP prompts: general workflows that tell the agent which tools to combine.
// They describe a method, not a particular network: every address and
// interface comes from the arguments or from what the tools report.

export interface PromptArg { name: string; description: string; required?: boolean }
export interface PromptDef {
  name: string;
  description: string;
  arguments: PromptArg[];
  render: (args: Record<string, string | undefined>) => string;
}

const opt = (v: string | undefined, fallback: string) => (v && v.trim() ? v.trim() : fallback);

export const PROMPTS: PromptDef[] = [
  {
    name: 'troubleshoot_blocked_traffic',
    description: 'Find out why traffic between two hosts or networks is blocked, from live logs, rule order and interface settings',
    arguments: [
      { name: 'source', description: 'Source host or network', required: true },
      { name: 'destination', description: 'Destination host, network or hostname', required: true },
      { name: 'port', description: 'Destination port, if known' },
    ],
    render: a => `Find out why traffic from ${a.source} to ${a.destination}${a.port ? ` port ${a.port}` : ''} is blocked on this OPNsense firewall. Work from live data only and change nothing.

1. get_firewall_log with host=${a.source}${a.port ? ` and port=${a.port}` : ''} (and action=block): is the traffic reaching the firewall, which interface does it arrive on, and which rule (label/description) matched?
2. If nothing is logged, the traffic may not reach the firewall at all (same-subnet traffic, wrong gateway on the client) or the blocking rule does not log. Say which.
3. list_firewall_rule_order for the arriving interface: walk the rules in evaluation order. Remember the tier outranks the sequence number: automatic, then floating, then interface-group, then single-interface rules. A block on a group beats a pass on a member interface. Name the first quick rule that matches.
4. interface_get_config on the arriving interface: "Block private networks" or "Block bogon networks" drops RFC1918/bogon sources before any user rule.
5. If the destination is behind a NAT or port forward, check nat_list_port_forwards / nat_list_outbound.
6. Answer with: the rule or setting responsible, the evidence, and the smallest change that would allow only this traffic. Do not apply it; propose it.`,
  },
  {
    name: 'safe_firewall_change',
    description: 'Make a firewall change with a backup, a dry run, a check afterwards and a way back',
    arguments: [{ name: 'change', description: 'The change to make, in plain words', required: true }],
    render: a => `Make this change on the OPNsense firewall: ${a.change}

1. Read the current state that the change touches (rules, aliases, NAT, interface settings) and restate exactly what will change, item by item.
2. list_backups: note the newest firewall config revision so it can be reverted with restore_backup. For firmware updates or anything that touches the whole system, create_snapshot first (ZFS installs) so the firewall can boot back into the old state.
3. If the server runs with OPNSENSE_DRY_RUN=true, run the change and show what would be sent. Otherwise show the exact tool calls and arguments and wait for confirmation before sending them.
4. Apply. For rules, put any pass exception in the same tier as the block it must beat (see list_firewall_rule_order).
5. Verify from live data: the rule/alias/setting reads back as intended, get_firewall_log shows the expected pass/block, and clear_firewall_states for the affected hosts if old connections must be re-evaluated.
6. Report what changed and how to undo it (the backup revision, or the inverse tool calls).`,
  },
  {
    name: 'egress_review',
    description: 'Review outbound (egress) traffic: what is being blocked, and which allow rules are never used',
    arguments: [{ name: 'interface', description: 'Limit the review to one interface (identifier or description)' }],
    render: a => `Review egress on this OPNsense firewall${a.interface ? ` for interface ${a.interface}` : ''}. Read only; change nothing.

1. get_firewall_log with action=block${a.interface ? ` and interface=${a.interface}` : ''} (a few hundred entries): group by source host and destination/port. Which devices are trying to reach what, and how often?
2. For the noisiest sources, look up the device: list_kea_leases (hostname) or list_arp_entries.
3. list_firewall_rule_order with unusedOnly=true${a.interface ? ` and interface=${a.interface}` : ''}: enabled rules with no hits since the ruleset was last loaded. Say how long ago that probably was before calling a rule unused.
4. Summarize: expected blocks (noise), blocks that look like a broken device or a missing allow, and allow rules that are candidates for removal. Recommend only; do not change rules.`,
  },
  {
    name: 'add_allow_rule',
    description: 'Add a narrow pass rule for one flow, placed where it will actually take effect',
    arguments: [
      { name: 'source', description: 'Source host, network or alias', required: true },
      { name: 'destination', description: 'Destination host, network or alias', required: true },
      { name: 'port', description: 'Destination port(s)', required: true },
      { name: 'protocol', description: 'TCP, UDP or TCP/UDP (default TCP)' },
    ],
    render: a => `Allow ${opt(a.protocol, 'TCP')} from ${a.source} to ${a.destination} port ${a.port} on this OPNsense firewall, and nothing more.

1. Find the interface the traffic arrives on (interface_list_overview / interface_get_config, or get_firewall_log for a blocked attempt).
2. list_firewall_rule_order for that interface: find the rule that blocks this flow today and its tier. The new pass must be in the same tier as that block, with a lower sequence, or it will never be reached. A single-interface pass cannot beat a group or floating block: put it on the same group, or make it floating.
3. Prefer existing aliases (list_firewall_aliases) over raw addresses; for "anything outside my networks" use a negated destination (destinationNot) rather than "any".
4. Show the exact create_firewall_rule arguments, with enabled=false, and wait for confirmation. Then create it, put it before the block with move_firewall_rule, and enable it with update_firewall_rule. Use the safe_firewall_change steps if the server is not in dry-run mode.
5. Verify with get_firewall_log that the flow now passes, and clear_firewall_states for the source if an old blocked state lingers.`,
  },
];

export function listPrompts() {
  return PROMPTS.map(({ name, description, arguments: args }) => ({ name, description, arguments: args }));
}

export function getPrompt(name: string, args: Record<string, string | undefined> = {}) {
  const p = PROMPTS.find(x => x.name === name);
  if (!p) return null;
  const missing = p.arguments.filter(a => a.required && !(args[a.name] ?? '').trim()).map(a => a.name);
  if (missing.length) throw new Error(`Missing required argument(s): ${missing.join(', ')}`);
  return {
    description: p.description,
    messages: [{ role: 'user' as const, content: { type: 'text' as const, text: p.render(args) } }],
  };
}
