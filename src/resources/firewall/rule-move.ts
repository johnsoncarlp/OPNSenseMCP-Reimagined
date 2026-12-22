// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Which sequence numbers to set so that a rule comes right before another.
//
// OPNsense has an endpoint for this (firewall/filter/moveRuleBefore, 25.1.5),
// but on 25.1 it can answer "ok" and leave the rule behind its target, or give
// both the same number. So the numbers are worked out here and set with
// setRule, which works the same on every release.

/** One stored rule: priority group (tier, and order of the interface group) and sequence. */
export interface PlacedRule { uuid: string; group: string; sequence: number }
export interface SequenceChange { uuid: string; sequence: number }

export const MAX_SEQUENCE = 999999;

/**
 * The changes that put `uuid` right before `before`, in the order to send
 * them: at no point do two other rules trade places, so a request that fails
 * halfway leaves a valid order. Empty when the rule is already there. As few
 * rules as possible are renumbered: usually only the one that moves.
 */
export function planMove(rules: PlacedRule[], uuid: string, before: string): SequenceChange[] {
  const moving = rules.find(r => r.uuid === uuid);
  const target = rules.find(r => r.uuid === before);
  if (!moving || !target) throw new Error('Both rules must exist');
  const others = rules.filter(r => r.group === target.group && r.uuid !== uuid)
    .sort((a, b) => a.sequence - b.sequence);
  const at = others.findIndex(r => r.uuid === before);
  // A rule with the target's own number may be evaluated on either side of it: go after it.
  const previous = at > 0 ? others[at - 1].sequence : 0;
  // Rules that share the target's number and are listed after it: they would sit between
  // the moved rule and the target, so they go after the target (#225).
  const tied = new Set(others.slice(at + 1).filter(r => r.sequence === target.sequence).map(r => r.uuid));

  if (!tied.size && moving.sequence > previous && moving.sequence < target.sequence) return [];
  const gap = target.sequence - previous;
  if (!tied.size && gap >= 2) return [{ uuid, sequence: previous + Math.floor(gap / 2) }];

  // No room, or ties: push the target, the rules tied with it, and those after them as far as needed, up.
  for (const step of [10, 1]) {
    const pushed: SequenceChange[] = [];
    let next = previous + 2 * step;
    for (const r of others.slice(at)) {
      if (r.sequence >= next && r !== target && !tied.has(r.uuid)) break;
      pushed.push({ uuid: r.uuid, sequence: next });
      next += step;
    }
    if (next - step <= MAX_SEQUENCE) {
      // Raised ones highest first, then lowered ones lowest first: no rule passes another on the way,
      // also when ties make the target and its tied rules go down.
      const old = new Map(others.map(r => [r.uuid, r.sequence]));
      const changed = pushed.filter(c => c.sequence !== old.get(c.uuid));
      const raised = changed.filter(c => c.sequence > old.get(c.uuid)!).sort((a, b) => b.sequence - a.sequence);
      const lowered = changed.filter(c => c.sequence < old.get(c.uuid)!).sort((a, b) => a.sequence - b.sequence);
      return [...raised, ...lowered, { uuid, sequence: previous + step }];
    }
  }
  throw new Error(`There is no room before this rule: sequence numbers end at ${MAX_SEQUENCE}. Lower the sequence of the rules before it first.`);
}

/** The rules as they will be once `changes` are saved. */
export function withChanges<T extends PlacedRule>(rules: T[], changes: SequenceChange[]): T[] {
  const set = new Map(changes.map(c => [c.uuid, c.sequence]));
  return rules.map(r => (set.has(r.uuid) ? { ...r, sequence: set.get(r.uuid)! } : r));
}

/** Whether `uuid` now comes right before `before`, with a number of its own. */
export function isRightBefore(rules: PlacedRule[], uuid: string, before: string): boolean {
  const moved = rules.find(r => r.uuid === uuid);
  const target = rules.find(r => r.uuid === before);
  return !!moved && !!target && moved.group === target.group && moved.sequence < target.sequence &&
    !rules.some(r => r !== moved && r !== target && r.group === target.group && r.sequence >= moved.sequence && r.sequence <= target.sequence);
}
