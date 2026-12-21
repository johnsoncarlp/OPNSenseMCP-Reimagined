# Roadmap

What each release is for. The [milestones](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/milestones) hold the exact list of issues, and [CHANGELOG.md](CHANGELOG.md) what has shipped. Plans can change, so there are no dates.

A minor release (`1.N.0`) brings new tools around one theme. A patch release (`1.x.N`) only fixes bugs and security problems.

## Coming releases

### 1.3.0: Troubleshooting

Read-only tools that show what is wrong right now: log files, interface errors and live traffic, system health, services, DNS queries, discovered hosts, VPN sessions and a port test. Firewall states and rules come back in a much shorter form. Drops Node.js 20. [Milestone](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/milestone/2)

### 1.4.0: Safer firewall changes

First roles, which set per area what a server may do ([#155](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues/155)), and separate API keys for reading and changing ([#185](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues/185)). Then the tools that change things: moving and ordering rules, floating rules, temporary blocks, service control, and a diff between two configurations. [Milestone](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/milestone/4)

Released together with 1.3.0, as a separate version: stay on 1.3.0 if you only want the troubleshooting tools.

### 1.5.0: Updates and health

Is it safe to update, and did it go well? Plugins and the security audit, services still running an old version, a health summary to compare before and after, and certificates about to expire. [Milestone](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/milestone/6)

### 1.6.0: Roles required, and DNS management

**Breaking:** a server without a role becomes read-only ([#159](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues/159)). 1.4.0 and 1.5.0 announce it at startup. Also adds DNS overrides, forwards and access lists. [Milestone](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/milestone/9)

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

- **1.2**: tools rebuilt as separate feature modules, a script that creates an API user with only the privileges it needs, and arguments checked before a tool runs
- **1.1**: fixes from the first code review
- **1.0**: first release of this project
