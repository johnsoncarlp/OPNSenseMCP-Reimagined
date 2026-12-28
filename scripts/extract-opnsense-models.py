#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Carl Johnson
"""Extract the fields that OPNsense's API accepts, for tests/core/model-check.test.ts.

OPNsense answers "saved" to a field it does not have, so a wrong name in a
write tool shows nowhere. This reads the field names, required flags, options
and limits from OPNsense's own model files, per release.

  scripts/extract-opnsense-models.py <release>=<core checkout>,<plugins checkout> ... > tests/fixtures/opnsense-models.json

Check out the tag of each supported release first, for example 26.7.11 of
github.com/opnsense/core and github.com/opnsense/plugins. Add a release, or
renew one, when the supported releases change.
"""
import glob
import json
import sys
import xml.etree.ElementTree as ET

# What the API calls the item -> model file, path in it. The key is the start of the
# request path in lower case and without '_', which OPNsense treats alike.
ITEMS = {
    "firewall/filter/rule": ("Firewall/Filter", "rules.rule"),
    "firewall/sourcenat/rule": ("Firewall/Filter", "snatrules.rule"),
    "firewall/dnat/rule": ("Firewall/DNat", "rule"),
    "firewall/alias/item": ("Firewall/Alias", "aliases.alias"),
    "firewall/category/item": ("Firewall/Category", "categories.category"),
    "unbound/settings/hostoverride": ("Unbound/Unbound", "hosts.host"),
    "unbound/settings/dnsbl": ("Unbound/Unbound", "dnsbl.blocklist"),
    "monit/settings/alert": ("Monit/Monit", "alert"),
    "monit/settings/service": ("Monit/Monit", "service"),
    "monit/settings/test": ("Monit/Monit", "test"),
    "kea/dhcpv4/reservation": ("Kea/KeaDhcpv4", "reservations.reservation"),
    "interfaces/vlansettings/item": ("Interfaces/Vlan", "vlan"),
    "interfaces/assignment/item": ("Interfaces/NetworkInterface", "interface"),
    "routing/settings/gateway": ("Routing/Gateways", "gateway_item"),
    "routing/groupsettings/": ("Routing/GatewayGroups", "gateway_group"),
    "trust/cert/": ("Trust/Cert", "cert"),
    "diagnostics/packetcapture/": ("Diagnostics/PacketCapture", ""),
    "haproxy/settings/server": ("HAProxy/HAProxy", "servers.server"),
    "haproxy/settings/backend": ("HAProxy/HAProxy", "backends.backend"),
    "haproxy/settings/frontend": ("HAProxy/HAProxy", "frontends.frontend"),
    "haproxy/settings/acl": ("HAProxy/HAProxy", "acls.acl"),
    "haproxy/settings/action": ("HAProxy/HAProxy", "actions.action"),
    "acmeclient/actions/": ("AcmeClient/AcmeClient", "actions.action"),
    "acmeclient/settings/certificate": ("AcmeClient/AcmeClient", "certificates.certificate"),
}


def options(node):
    """Option values, also in named groups: {group: [values]} is flattened."""
    out = []
    for option in node:
        if len(option):
            out += options(option)
        else:
            out.append(option.get("value", option.tag))
    return out


def fields(node, prefix=""):
    out = {}
    for child in node:
        if not isinstance(child.tag, str):
            continue
        kind = child.get("type")
        if kind is None or kind == "ContainerField":
            out.update(fields(child, f"{prefix}{child.tag}."))
            continue
        text = {e.tag: (e.text or "").strip() for e in child if isinstance(e.tag, str)}
        field = {"type": kind.split("\\")[-1]}
        if text.get("Required") == "Y":
            field["required"] = True
            if text.get("Default", text.get("default", "")) != "":
                field["default"] = text.get("Default", text.get("default"))
        if text.get("Multiple", text.get("multiple")) == "Y":
            field["multiple"] = True
        for tag, name in (("MinimumValue", "min"), ("MaximumValue", "max")):
            if text.get(tag, "").lstrip("-").isdigit():
                field[name] = int(text[tag])
        if text.get("Mask"):
            field["mask"] = text["Mask"]
        if text.get("ChangeCase"):
            field["case"] = text["ChangeCase"].lower()
        if text.get("EnableRanges") == "Y":
            field["ranges"] = True
        listed = child.find("OptionValues")
        if listed is not None and len(listed):
            field["options"] = options(listed)
        out[prefix + child.tag] = field
    return out


def model(sources, name):
    for source in sources:
        for path in glob.glob(f"{source}/**/mvc/app/models/OPNsense/{name}.xml", recursive=True):
            return ET.parse(path).getroot().find("items")
    return None


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    out = {}
    for arg in sys.argv[1:]:
        release, _, sources = arg.partition("=")
        out[release] = {}
        for key, (name, path) in ITEMS.items():
            node = model(sources.split(","), name)
            for part in filter(None, path.split(".")):
                node = node.find(part) if node is not None else None
            if node is not None:
                out[release][key] = {"path": path, "fields": fields(node)}
    # One line per item, so that a new release gives a readable diff.
    print("{" + ",".join(f'\n"{r}": {{' + ",".join(f"\n {json.dumps(k)}: {json.dumps(m, sort_keys=True)}" for k, m in sorted(items.items())) + "\n}" for r, items in out.items()) + "\n}")


main()
