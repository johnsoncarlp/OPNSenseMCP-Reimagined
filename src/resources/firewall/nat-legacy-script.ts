// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// PHP run on the firewall over SSH for NAT edits on releases without a NAT API
// (port forwards before 26.1, legacy outbound rules and the NAT mode before 26.1.11).
// Kept free of ${ and backticks so it can live in a String.raw template.
export const LEGACY_NAT_PHP = String.raw`
<?php
// Legacy (pre-26.1) NAT edits, run by the OPNsense MCP over SSH with php reading this
// script from stdin. Uses OPNsense's own config functions, the same ones the GUI pages
// firewall_nat*.php use, so config.xml is written by OPNsense itself (with its revision
// history and backups). The request is the base64 JSON decoded below; the answer is one
// line of JSON on stdout.
require_once('config.inc');
require_once('util.inc');
require_once('filter.inc');

function out($a) { echo json_encode($a) . "\n"; exit(0); }
function fail($m) { out(['ok' => false, 'error' => $m]); }

$req = json_decode(base64_decode('MCP_REQUEST'), true);
if (!is_array($req) || empty($req['op'])) { fail('bad request'); }
global $config;

function addr_from(string $net, string $port = ''): array {
    $a = [];
    $not = strlen($net) && $net[0] == '!';
    if ($not) { $net = substr($net, 1); $a['not'] = true; }
    if ($net === '' || $net === 'any') { $a['any'] = true; }
    elseif (is_ipaddr($net) || is_subnet($net)) { $a['address'] = $net; }
    else { $a['network'] = $net; }   // wanip, lan, an alias, ...
    if ($port !== '') { $a['port'] = $port; }
    return $a;
}

/** The identifier of an interface the NAT pages offer, given by identifier or description. */
function pick_interface(string $wanted): string {
    $all = legacy_config_get_interfaces(['enable' => true], ['lo0']);
    $hits = [];
    foreach ($all as $id => $i) {
        if (strcasecmp((string)$id, $wanted) === 0) { return (string)$id; }
        if (strcasecmp((string)$i['descr'], $wanted) === 0) { $hits[] = (string)$id; }
    }
    if (count($hits) === 1) { return $hits[0]; }
    $known = [];
    foreach ($all as $id => $i) { $known[] = $id . ' (' . $i['descr'] . ')'; }
    fail((count($hits) ? 'several interfaces are' : 'no enabled interface is') . " called '$wanted'; known: " . implode(', ', $known));
}

function find_by_descr(array $rules, string $descr): array {
    $hits = [];
    foreach ($rules as $i => $r) { if (($r['descr'] ?? '') === $descr) { $hits[] = $i; } }
    return $hits;
}

/** Index of the one rule named by "#<index>" (checked against descr when given) or by description. */
function locate(array $rules, string $id): int {
    if (preg_match('/^#(\d+)$/', $id, $m)) {
        if (!isset($rules[(int)$m[1]])) { fail("no rule at position {$m[1]}"); }
        return (int)$m[1];
    }
    $hits = find_by_descr($rules, $id);
    if (count($hits) != 1) { fail((count($hits) ? 'several rules' : 'no rule') . " described '$id'"); }
    return $hits[0];
}

function save_and_apply(string $what) {
    write_config("MCP: $what");
    filter_configure();
}

switch ($req['op']) {
case 'set_mode':
    if (!in_array($req['mode'], ['automatic', 'hybrid', 'advanced', 'disabled'], true)) { fail('bad mode'); }
    config_read_array('nat', 'outbound')['mode'] = $req['mode'];
    save_and_apply("NAT outbound mode {$req['mode']}");
    out(['ok' => true, 'mode' => $req['mode']]);

case 'add_pf':
    $rules = &config_read_array('nat', 'rule');
    $d = (string)($req['descr'] ?? '');
    if ($d === '') { fail('a description is required: it is how this rule is found again'); }
    if (count(find_by_descr($rules, $d))) { fail("a port forward described '$d' exists already"); }
    $if = pick_interface((string)$req['interface']);
    // Only these have an "<interface>ip"; OPNsense switches a rule with an unknown destination off.
    if (empty($req['destination']) && !preg_match('/^(wan|lan|opt[0-9]+)$/', $if)) {
        fail("'$if' is a group and has no address of its own: choose one interface, or add the rule in the web interface");
    }
    $e = [
        'interface' => $if, 'ipprotocol' => 'inet', 'descr' => $d,
        'source' => addr_from((string)($req['source'] ?? 'any'), (string)($req['source_port'] ?? '')),
        'destination' => addr_from((string)($req['destination'] ?? ($if . 'ip')), (string)$req['destination_port']),
        'target' => $req['target'], 'local-port' => (string)($req['local_port'] ?? $req['destination_port']),
        // 'pass': the redirect passes its own traffic; '': nothing gets through without a filter rule.
        'associated-rule-id' => ($req['pass'] ?? true) ? 'pass' : '',
        'created' => make_config_revision_entry(), 'updated' => make_config_revision_entry(),
    ];
    if (($req['protocol'] ?? 'tcp') !== 'any') { $e['protocol'] = $req['protocol'] ?? 'tcp'; }
    if (!empty($req['disabled'])) { $e['disabled'] = true; }
    if (!empty($req['log'])) { $e['log'] = true; }
    $rules[] = $e;
    save_and_apply("port forward '$d' added");
    out(['ok' => true, 'id' => '#' . (count($rules) - 1)]);

case 'del_pf':
    $rules = &config_read_array('nat', 'rule');
    $i = locate($rules, (string)$req['id']);
    $assoc = $rules[$i]['associated-rule-id'] ?? '';
    $d = $rules[$i]['descr'] ?? '';
    unset($rules[$i]);
    $rules = array_values($rules);
    if ($assoc !== '' && $assoc !== 'pass') {   // linked filter rule, removed with it as the GUI does
        $f = &config_read_array('filter', 'rule');
        foreach ($f as $k => $r) { if (($r['associated-rule-id'] ?? '') === $assoc) { unset($f[$k]); } }
        $f = array_values($f);
    }
    save_and_apply("port forward '$d' deleted");
    out(['ok' => true]);

case 'add_out':
    $rules = &config_read_array('nat', 'outbound', 'rule');
    $d = (string)($req['descr'] ?? '');
    if ($d === '') { fail('a description is required: it is how this rule is found again'); }
    if (count(find_by_descr($rules, $d))) { fail("an outbound NAT rule described '$d' exists already"); }
    $if = pick_interface((string)$req['interface']);
    $e = [
        'interface' => $if, 'ipprotocol' => 'inet', 'protocol' => 'any', 'descr' => $d,
        'source' => ['network' => $req['source'] ?? 'any'],
        'destination' => ($req['destination'] ?? '') === '' || ($req['destination'] ?? '') === 'any'
            ? ['any' => true] : addr_from((string)$req['destination']),
        'target' => (string)($req['target'] ?? ''), 'targetip_subnet' => 0, 'sourceport' => '',
        'created' => make_config_revision_entry(), 'updated' => make_config_revision_entry(),
    ];
    if (!empty($req['nonat'])) { $e['nonat'] = true; }
    if (!empty($req['disabled'])) { $e['disabled'] = true; }
    if (!empty($req['log'])) { $e['log'] = true; }
    $rules[] = $e;
    save_and_apply("outbound NAT '$d' added");
    out(['ok' => true, 'id' => '#' . (count($rules) - 1)]);

case 'del_out':
    $rules = &config_read_array('nat', 'outbound', 'rule');
    $i = locate($rules, (string)$req['id']);
    $d = $rules[$i]['descr'] ?? '';
    unset($rules[$i]);
    $rules = array_values($rules);
    save_and_apply("outbound NAT '$d' deleted");
    out(['ok' => true]);
}
fail("unknown op {$req['op']}");
`;
