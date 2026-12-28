# Roadmap

What each release is for. The [milestones](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/milestones) hold the exact list of issues, and [CHANGELOG.md](CHANGELOG.md) what has shipped. Plans can change, so there are no dates.

## Versions

Versions follow [Semantic Versioning](https://semver.org/): `major.minor.patch`.

| Release | Example | What it carries | Safe to update? |
|---|---|---|---|
| Patch | 1.3.**1** | Bug and security fixes only | Yes |
| Minor | 1.**4**.0 | New tools and features around one theme | Yes. New tools may need more privileges for a limited API user; the changelog says which |
| Major | **2**.0.0 | Changes that can break your setup | Read the changelog's upgrade notes first |

Dropping a Node.js version that has reached its end of life is announced in the changelog, and can come in a minor release. 1.5.0 makes one other exception, a safer default for new HAProxy servers (see below); its changelog will have the upgrade note.

## Coming releases

### 1.4.3: Bug fixes

The HAProxy tools save what they are given: servers, backends, frontends, ACLs and actions are stored the way the plugin expects, an update changes only the given fields, and a change HAProxy does not accept is reported. Also a consistent count of large firewall state tables. [Milestone](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/milestone/19)

### 1.5.0: Updates and health

Is it safe to update, and did it go well? Plugins and the security audit, services still running an old version, a health summary to compare before and after, and certificates about to expire. Also: the integration suite becomes something anyone can run against their own test firewalls ([#235](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues/235)), every file carries its license ([#236](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues/236)), and with two keys, chosen features such as aliases can be read with the change key ([#241](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues/241)).

**Changed default:** servers added with the HAProxy tools get their certificate checked when TLS is on, as in OPNsense itself. `sslVerify: false` turns it off, for example for a self-signed certificate. Existing servers keep their setting. [Milestone](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/milestone/6)

### 2.0.0: Roles required, and DNS management

**Breaking:** a server without a role becomes read-only ([#159](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues/159)). From 1.4.0 on, a server without a role announces it at startup. Also adds DNS overrides, forwards and access lists. [Milestone](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/milestone/9)

## Later

Planned by theme, without a version yet:

1. NAT: change, switch and move existing rules
2. Routes and interfaces: static routes, gateways, virtual IPs, LAGG, bridges, interface assignment
3. DHCP: Kea and Dnsmasq
4. VPN and intrusion detection: WireGuard, session control, Suricata
5. Administration: syslog, cron, tunables, high availability, users and API keys
6. Plugins: CrowdSec, Tailscale, dynamic DNS, UPS, FRR, LLDP, Wake-on-LAN, more for ACME and HAProxy
7. Traffic shaper and captive portal

Missing something, or want one of these sooner? [Open an issue](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues) or add a 👍 to an existing one.

## Released

- **1.4**: safer firewall changes: roles that limit what a server may do, separate API keys for reading and changing, rule order and floating rules, categories, temporary blocks through an external alias, service control, and a diff between two configurations. 1.4.1: a read-only API user that really only reads, `create-api-user.mjs --update`, and bug fixes. 1.4.2: read tools send only reads, a usable viewer that reads leases, no secrets in answers, and API keys in a settings file outside the MCP client's config
- **1.3**: troubleshooting: read-only tools that show what is wrong right now, such as log files, interface errors and live traffic, system health, services, DNS queries, discovered hosts, VPN sessions and a port test. Drops Node.js 20
- **1.2**: tools rebuilt as separate feature modules, a script that creates an API user with only the privileges it needs, and arguments checked before a tool runs
- **1.1**: fixes from the first code review
- **1.0**: first release of this project
