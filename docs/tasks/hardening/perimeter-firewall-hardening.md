---
title: Harden the Internet Edge — Perimeter Firewall Review, Anti-Spoofing, BGP and Exposure Self-Audit
type: workflow
platforms: [Linux]
languages: [Bash]
tasks: [Hardening, Assurance]
category: Workflow
security_domain: Network
author: RJGProjectz
date_created: 2026-11-30
last_updated: 2026-12-01
tags: [firewall, perimeter, internet-edge, rule-review, egress-filtering, anti-spoofing, urpf, bogons, bgp, rpki, ddos, exposure, nmap, ndiff, pfsense, fortigate, palo-alto, cisco-asa]
aliases: [perimeter firewall hardening, edge firewall review, firewall rule base review, any-any rule, shadowed rules, unused firewall rules, egress filtering, BCP 38, uRPF, bogon filtering, RPKI, route origin validation, BGP security, RTBH, external exposure scan, outside-in scan, attack surface diff]
difficulty: advanced
verified: true
last_verified: 2026-11-30
---

# Harden the Internet Edge — Perimeter Firewall Review, Anti-Spoofing, BGP and Exposure Self-Audit
> **Created**: 2026-11-30T19:00:00Z
> **Last Modified**: 2026-12-01T15:00:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: VALIDATE BEFORE EXECUTION**
> Removing or tightening rules on a perimeter firewall, enabling reverse-path checks or changing BGP
> policy can cut off production traffic. Check commands here are read-only; configuration snippets
> are examples. Disable a rule and watch for a period before deleting it, work in a change window
> with a rollback plan, and scan only address ranges your organization owns. Commands were checked
> against vendor documentation, not run in a lab: confirm syntax for your software release.

**Trigger:** a periodic firewall review is due (PCI DSS asks for one at least every six months),
you inherit an edge firewall, or an outside scan shows a service you did not expect.

**Goal:** every rule at the internet edge has an owner and a reason, inbound and outbound default
to deny with logging, spoofed and bogon traffic is dropped, your routes are protected against
hijack, and you find a newly exposed service before someone else does.

| # | Control | Stops |
| :--- | :--- | :--- |
| 1 | Rule-base review: no any-any, shadowed, unused or unlogged rules | Forgotten paths into the network |
| 2 | Inbound default deny; published services only through a DMZ | Direct exposure of internal hosts |
| 3 | Egress filtering | Command-and-control, data theft, your hosts attacking others |
| 4 | Anti-spoofing (BCP 38) and bogon filters | Spoofed sources in both directions |
| 5 | Management plane not on the internet | Takeover of the firewall itself |
| 6 | BGP hygiene: RPKI, prefix filters, session protection | Route hijack and leaks (only if you run BGP) |
| 7 | Upstream DDoS plan | Link saturation the firewall cannot absorb |
| 8 | Scheduled outside-in scan with diff | Exposure that appears between reviews |

## 1. Review the rule base

Export the rule base with hit counters, then work through this table from the top.

| Finding | How to recognise it | Action |
| :--- | :--- | :--- |
| Any-any | Source, destination or service is `any` on an allow rule | Replace with named objects and ports; never `any` in all three |
| Shadowed rule | An earlier, broader rule matches first, so this one never fires | Delete it, or move it up if it was meant to be an exception |
| Redundant rule | Same effect as another rule | Merge |
| Unused rule | Zero hits over 90 days (check the counter was not reset by a reboot) | Disable, wait one business cycle, then delete |
| Unlogged rule | Logging off on an allow or deny rule | Log all denies at the edge and all allows to and from sensitive zones |
| Temporary rule | "temp", "test", a name, or an expiry date in the past | Remove; require an expiry on every temporary rule |
| No owner | No ticket or owner in the description | Find one or schedule removal |
| Wide service | Port ranges, "all TCP", risky services (Telnet, FTP, SMB, RDP) from the internet | Narrow to the application's ports; move remote administration behind VPN or ZTNA |
| No final deny | The rule base relies on an implicit deny that is not logged | Add an explicit deny-all with logging as the last rule |

Read rules and counters:

```text
pfctl -vvsr                                    (pfSense/OPNsense: rules with evaluations, packets, states)
nft list ruleset                               (Linux nftables: counters show where rules have "counter")
show access-list                               (Cisco ASA: hitcnt per ACE)
show running security-policy                   (Palo Alto: effective rule base)
show rule-hit-count vsys vsys-name vsys1 rule-base security rules all     (Palo Alto: hit counts)
show firewall policy                           (FortiGate: policies; hit count and last-used are in the GUI policy list)
```

Test what a given flow would hit before and after a change:

```text
packet-tracer input outside tcp 198.51.100.7 40000 203.0.113.10 443       (Cisco ASA)
test security-policy-match from untrust to dmz source 198.51.100.7 destination 203.0.113.10 protocol 6 destination-port 443     (Palo Alto)
diagnose firewall iprope lookup 198.51.100.7 40000 203.0.113.10 443 tcp wan1     (FortiGate)
```

Palo Alto's **Policy Optimizer** lists unused rules and port-based rules with the applications
actually seen on them. For other products, sort the export by hit count and last-hit date.

Rule order that keeps reviews short: anti-spoofing and bogon drops, then specific denies, then
specific allows, then the logged deny-all.

→ [Firewall default-deny audit (hosts)](../assurance/firewall-default-deny.md)

## 2. Inbound: publish through a DMZ

- Internet-reachable services live in a DMZ zone. No rule forwards the internet straight to the
  internal LAN.
- DMZ to internal is itself default deny: a web server reaches its database on one port, nothing
  else.
- Web applications sit behind a reverse proxy or WAF
  ([WAF fundamentals](waf-fundamentals-and-tuning.md)).
- Remote administration (RDP, SSH, vendor remote tools) is never published; it goes through the
  [VPN](vpn-gateway-hardening.md) or [ZTNA](../../fundamentals/networking/sase-ztna.md).
- Each port forward or static NAT has a matching entry in the asset inventory with an owner.

## 3. Egress: default deny outbound

Most edge firewalls ship with "inside to outside: allow any". Change that, starting with servers.

| Traffic | Rule |
| :--- | :--- |
| DNS (53, 853) | Only from your resolvers to their forwarders; clients use the internal resolvers |
| Web (80, 443) | Users through the proxy or secure web gateway; servers to named update and API destinations |
| SMTP (25) | Only from mail servers |
| NTP (123) | Only from your time servers to their upstream sources |
| SMB (445), NetBIOS (137-139), RPC (135), LDAP (389/636), Kerberos (88) | Block to the internet; stops credential leaks to attacker SMB servers and worm spread |
| Telnet, TFTP, SNMP, IRC and other unused protocols | Block |
| Destinations in bogon ranges | Block (section 4) |
| Everything else | Deny and log |

Outbound denies are a detection source: a server that suddenly tries a new destination is worth a
look.

→ [Restrict outbound traffic per service](per-service-egress-control.md) ·
[DNS tunnelling detection (SPL)](../../detection/spl/dns-tunneling.md)

## 4. Anti-spoofing and bogons

BCP 38 (RFC 2827) and BCP 84 (RFC 3704): only forward packets whose source address could
legitimately arrive on that interface.

| Direction | Drop |
| :--- | :--- |
| Inbound on the internet interface | Sources in RFC 1918 space, loopback, link-local, multicast, reserved and documentation ranges (the IANA special-purpose registry); sources inside your **own** public prefixes |
| Outbound to the internet | Any source that is not one of your own prefixes (or your NAT address) |

Unicast reverse-path forwarding (uRPF) automates the check on routers: **strict** mode where the
path is symmetric (single-homed edges, LAN interfaces), **feasible-path or loose** mode on
multi-homed uplinks where strict mode drops legitimate asymmetric traffic.

```text
! Cisco IOS / IOS XE, LAN-facing or single-homed interface (strict)
interface GigabitEthernet0/1
 ip verify unicast source reachable-via rx

! Cisco ASA
ip verify reverse-path interface outside
```

```bash
# Linux router: strict reverse-path filter (1 = strict, 2 = loose)
sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter
```

```text
# nftables equivalent, covers IPv4 and IPv6: drop when there is no route back out the arrival interface
table inet filter {
    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        fib saddr . iif oif missing counter drop
    }
}
```

FortiGate performs a feasible-path reverse-path check by default; `strict-src-check` under
`config system settings` makes it strict. Palo Alto has a Spoofed IP Address drop option in Zone
Protection profiles, which its best-practice guide recommends for internal zones; on the internet
zone, use explicit deny rules for the special-purpose source ranges.

A static bogon list covers the special-purpose ranges, which rarely change. Do not hard-code
"unallocated" IPv4 space: IANA has handed every block to the regional registries, which keep
assigning it, so a copied list goes stale and blocks real users. If you want
full bogons, take a maintained feed (for example Team Cymru's) rather than a copied list.

## 5. Management plane

The firewall's own admin interface must not be reachable from the internet: dedicated management
network, jump host, SSO with MFA, source-address limits, default accounts and certificates
replaced. Per-product settings are in
[SD-WAN hardening, section 2](sd-wan-hardening.md#2-lock-down-the-management-plane).

Also at the edge: disable services the firewall offers but you do not use (SNMP v1/v2c, UPnP,
NAT-PMP, HTTP redirect, captive portal, unused VPN portals), and stop it answering on the WAN
interface for anything except the tunnels it terminates.

## 6. BGP hygiene (only if you announce your own prefixes)

If your ISP announces your addresses for you, ask them about items 1 and 2 and skip the rest.

| # | Practice | What it does |
| :--- | :--- | :--- |
| 1 | **Create ROAs** for your prefixes at your regional registry (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC) | Lets other networks reject a hijack of your prefix. Set `maxLength` to exactly what you announce |
| 2 | **Route origin validation (ROV)**: reject RPKI-invalid routes from peers and transit | Stops you following someone else's hijack |
| 3 | **Prefix filters** on every session: accept only what a customer may send; announce only your own prefixes; drop bogon prefixes, too-specific prefixes (longer than /24 IPv4, /48 IPv6) and your own space coming back | Stops leaks in both directions |
| 4 | **Maximum-prefix limits** per neighbour | Contains a full-table leak |
| 5 | **Session protection**: TCP-AO (RFC 5925) or, where unsupported, TCP MD5; GTSM (RFC 5082) TTL check; ACL so only neighbour addresses reach TCP 179 | Stops session reset and injection |
| 6 | **Keep contact data current** in your registry records and PeeringDB | Others can reach you when something leaks |

Items 1, 3 and 6 with anti-spoofing (section 4) are the four MANRS actions for network operators
(global validation, filtering, coordination, anti-spoofing).

```bash
# Is my announcement covered by a valid ROA? (RIPEstat public API; works for any registry's space)
ASN="AS64500"; PREFIX="192.0.2.0/24"
curl -s "https://stat.ripe.net/data/rpki-validation/data.json?resource=${ASN}&prefix=${PREFIX}" \
  | jq '.data | {status, validating_roas}'

# With a local Routinator validator
routinator validate --asn "${ASN#AS}" --prefix "$PREFIX"
```

```text
show bgp ipv4 unicast summary                  (Cisco IOS XE / FRRouting: sessions and prefix counts)
show rpki cache-connection                     (FRRouting: validator connection)
show rpki prefix-table                         (FRRouting: validated ROA payloads)
show ip bgp rpki servers                       (Cisco IOS XE: validator connection)
```

## 7. Plan for volumetric DDoS

A firewall cannot fix a saturated circuit: the traffic has already used the bandwidth when it
arrives. Arrange the answer upstream, before you need it.

| Option | How it works | Note |
| :--- | :--- | :--- |
| ISP or carrier scrubbing | The provider filters attack traffic in its network | Ask what is included, how it is triggered and how fast |
| Cloud scrubbing service | Your prefix is announced by the scrubbing provider (BGP diversion), clean traffic returns over a tunnel | Needs your own /24 or larger and BGP |
| CDN / reverse-proxy protection | Web traffic terminates at the provider | Protects only proxied services; keep origin addresses unpublished and firewalled to the provider's ranges |
| Remotely triggered black hole (RTBH) | You tag a victim address with the provider's blackhole community (RFC 7999 defines `65535:666`) and upstream drops traffic to it | Completes the attack for that one address but saves everything else |
| On-box protections | SYN cookies, per-source connection and rate limits, flood thresholds | Useful for small floods and state exhaustion only |

Write the runbook: who calls the provider, which numbers, which prefixes, what gets black-holed
first.

→ [Denial of service concepts](../../fundamentals/concepts/denial-of-service.md) ·
[DoS flood detection (Sigma)](../../detection/sigma/dos-flood.md)

## 8. Scheduled outside-in scan with diff

Run this from a host **outside** your network (a small cloud VM) against a file of ranges you own.
Tell your ISP or cloud provider if their terms require it. The value is in the diff: a port that
was closed yesterday and is open today.

```bash
#!/usr/bin/env bash
# Outside-in exposure scan of OWNED ranges with a day-over-day diff. Read-only.
set -euo pipefail

SCOPE="/etc/exposure/owned-ranges.txt"     # one CIDR or address per line; ranges you own, nothing else
OUT="/var/lib/exposure"
TODAY="$(date -u +%Y-%m-%d)"
NEW="${OUT}/scan-${TODAY}.xml"

mkdir -p "$OUT"
PREV="$(find "$OUT" -maxdepth 1 -name 'scan-*.xml' ! -name "scan-${TODAY}.xml" | sort | tail -n 1)"

# SYN scan needs root. -T3 is nmap's normal timing (use -T2 to go slower); add -p- weekly for all 65535 ports.
nmap -Pn -sS -T3 --top-ports 1000 --open -iL "$SCOPE" -oX "$NEW" >/dev/null

if [[ -n "$PREV" ]]; then
    # ndiff exits 1 when the scans differ, 0 when they are the same
    if ! ndiff "$PREV" "$NEW" > "${OUT}/diff-${TODAY}.txt"; then
        printf 'Exposure changed since %s - review %s\n' "$PREV" "${OUT}/diff-${TODAY}.txt" >&2
    fi
fi
```

Schedule it daily with cron or a systemd timer, and send a non-empty diff to the ticket queue.
Lines starting with `+` in the diff are new hosts or ports; `-` lines went away.

Second opinion from an internet-wide scanner (what attackers already see), no API key needed:

```bash
# Shodan InternetDB: open ports, product identifiers and known CVEs for one address you own
IP="192.0.2.20"
curl -s "https://internetdb.shodan.io/${IP}" | jq '{ip, ports, cpes, vulns}'
```

Censys and Shodan both offer authenticated search by network range and certificate name for wider
sweeps; search for your organization's certificate names to find hosts outside the ranges you
know about.

| Diff or lookup result | Action |
| :--- | :--- |
| New open port on a known host | Match to a change ticket; if none, close it and find who opened it |
| New host answering | Add to inventory or remove |
| Admin interface, database, RDP, SMB or SNMP visible | Close today |
| `vulns` list is not empty | Confirm the version, then patch or take the service off the internet |

For the full defender-side discovery method (certificate transparency, DNS zone review, cloud
endpoint exports, dangling DNS) see the
[external attack surface inventory](../assurance/external-attack-surface-inventory.md). The
[offensive reconnaissance workflow](../../offensive/osint-active-recon.md) shows the same
discovery from the attacker's side.

## Verification checklist

- [ ] No allow rule has `any` in source, destination and service together.
- [ ] Every rule has an owner or ticket reference; no rule has zero hits over the review period.
- [ ] The last rule is an explicit deny-all with logging, inbound and outbound.
- [ ] From an internal server, an outbound connection to an arbitrary internet address on TCP 445
      and on a random high port is denied and logged.
- [ ] A packet arriving on the internet interface with an RFC 1918 source is dropped (counter
      increments on the anti-spoofing rule).
- [ ] The outside-in scan shows only the published services, and yesterday's diff is empty or
      explained.
- [ ] If you run BGP: your prefixes validate as RPKI-valid, and invalid routes are rejected.
- [ ] The DDoS runbook names the provider contact and was tested in the last year.

ATT&CK relevance: these controls limit **T1190** (exploit public-facing application) and **T1133**
(external remote services) inbound, **T1071** (application-layer command and control) and
**T1048** (exfiltration over alternative protocol) outbound, and **T1498** (network denial of
service).

## Related

- [SD-WAN hardening](sd-wan-hardening.md)
- [VPN gateway hardening](vpn-gateway-hardening.md)
- [Restrict outbound traffic per service](per-service-egress-control.md)
- [Host firewall and port management](../administration/firewall-port-management.md)
- [External attack surface inventory](../assurance/external-attack-surface-inventory.md)
- [Firewall default-deny audit](../assurance/firewall-default-deny.md)
- [Microsegmentation](../../fundamentals/networking/microsegmentation.md)
- [IDS and IPS](../../fundamentals/concepts/ids-ips.md)

## Sources

- [NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy](https://csrc.nist.gov/pubs/sp/800/41/r1/final)
- [NIST SP 800-189 — Resilient Interdomain Traffic Exchange: BGP Security and DDoS Mitigation](https://csrc.nist.gov/pubs/sp/800/189/final)
- [RFC 2827 (BCP 38) — Network Ingress Filtering](https://www.rfc-editor.org/rfc/rfc2827)
- [RFC 3704 (BCP 84) — Ingress Filtering for Multihomed Networks](https://www.rfc-editor.org/rfc/rfc3704)
- [RFC 7454 (BCP 194) — BGP Operations and Security](https://www.rfc-editor.org/rfc/rfc7454)
- [RFC 7999 — BLACKHOLE Community](https://www.rfc-editor.org/rfc/rfc7999)
- [RFC 5925 — The TCP Authentication Option](https://www.rfc-editor.org/rfc/rfc5925)
- [IANA — IPv4 Special-Purpose Address Registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)
- [MANRS — Actions for Network Operators](https://manrs.org/netops/actions/)
- [Team Cymru — Bogon Reference](https://www.team-cymru.com/bogon-networks)
- [PCI DSS v4.0.1 — Requirement 1: Install and Maintain Network Security Controls](https://www.pcisecuritystandards.org/document_library/)
- [Nmap — Ndiff reference](https://nmap.org/book/ndiff-man.html)
- [Shodan — InternetDB API](https://internetdb.shodan.io/)
- [RIPEstat — RPKI Validation Status data call](https://stat.ripe.net/docs/data-api/api-endpoints/rpki-validation)
- [NLnet Labs — Routinator manual](https://routinator.docs.nlnetlabs.nl/)
- [FRRouting — Prefix origin validation using RPKI](https://docs.frrouting.org/en/latest/bgp.html#prefix-origin-validation-using-rpki)
- [Cisco — Unicast Reverse Path Forwarding (IOS XE 17)](https://www.cisco.com/c/en/us/td/docs/routers/asr920/configuration/guide/sec-data-urpf/17-1-1/b-sec-data-urpf-xe-17-1-asr920/b-sec-data-urpf-xe-17-1-asr920_chapter_00.html)
- [Cisco — IOS BGP command reference (show ip bgp rpki servers)](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_bgp/command/irg-cr-book/bgp-s1.html)
- [Fortinet — Reverse path forwarding and strict-src-check](https://community.fortinet.com/fortigate-3/technical-tip-reverse-path-forwarding-rpf-implementation-and-use-of-strict-src-check-enable-disable-96432)
- [Palo Alto Networks — DoS and Zone Protection best practices](https://docs.paloaltonetworks.com/best-practices/dos-and-zone-protection-best-practices/dos-and-zone-protection-best-practices/deploy-dos-and-zone-protection-using-best-practices)
- [Palo Alto Networks — Policy Optimizer](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/app-id/security-policy-rule-optimization)
- [nftables wiki — Matching routing information (fib)](https://wiki.nftables.org/wiki-nftables/index.php/Matching_routing_information)
- [nft(8) manual page](https://www.netfilter.org/projects/nftables/manpage.html)
