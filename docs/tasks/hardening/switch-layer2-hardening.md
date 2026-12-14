---
title: Harden Switch Layer 2 — Port Security, DHCP Snooping, ARP Inspection, STP Guards and IPv6 First-Hop Security
type: workflow
platforms: [Linux]
languages: [Bash]
tasks: [Hardening, Assurance]
category: Workflow
security_domain: Network
author: RJGProjectz
date_created: 2026-11-30
last_updated: 2026-12-04
tags: [switch, layer-2, lan, hardening, port-security, dhcp-snooping, dynamic-arp-inspection, ip-source-guard, bpdu-guard, root-guard, storm-control, dtp, vlan-hopping, private-vlan, ra-guard, dhcpv6-guard, cisco-ios]
aliases: [switch hardening, Layer 2 hardening, L2 security, port security, DHCP snooping, DAI, dynamic ARP inspection, IP source guard, BPDU guard, root guard, loop guard, storm control, disable DTP, native VLAN, VLAN hopping, private VLAN, protected port, RA guard, DHCPv6 guard, rogue DHCP server, errdisable]
difficulty: advanced
verified: true
last_verified: 2026-11-30
---

# Harden Switch Layer 2 — Port Security, DHCP Snooping, ARP Inspection, STP Guards and IPv6 First-Hop Security
> **Created**: 2026-11-30T19:30:00Z
> **Last Modified**: 2026-12-04T01:05:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: VALIDATE BEFORE EXECUTION**
> These features shut ports or drop traffic by design. Enabled in the wrong order (ARP inspection
> before the DHCP snooping table is populated, BPDU guard on a port that leads to another switch,
> snooping without a trusted uplink) they cause an outage. Configuration is shown in Cisco IOS /
> IOS XE style as an example; other vendors use different keywords. Pilot on one access switch in
> a change window with console access. Commands were checked against vendor documentation, not run
> in a lab: confirm syntax for your platform and release.

**Trigger:** you build or inherit a campus or office LAN, an assessment shows ARP spoofing or a
rogue DHCP server works, or someone plugs an unmanaged switch into a wall port.

**Goal:** a device on an access port can talk only as itself: it cannot answer DHCP, forge ARP or
router advertisements, become a trunk, influence spanning tree, or flood the VLAN.

Background: [ARP spoofing](../../fundamentals/concepts/arp-spoofing.md) ·
[MAC address spoofing](../../fundamentals/concepts/mac-address-spoofing.md) ·
[DHCP](../../fundamentals/networking/dhcp.md) ·
[man-in-the-middle](../../fundamentals/concepts/man-in-the-middle.md).

## Controls at a glance

| # | Control | Attack it stops | Depends on |
| :--- | :--- | :--- | :--- |
| 1 | Unused ports shut, in an unused VLAN | Walk-up access | - |
| 2 | Access ports fixed as access; DTP off; native VLAN unused and pruned | VLAN hopping (switch spoofing, double tagging) | - |
| 3 | Port security | MAC flooding (CAM overflow); hubs and unmanaged switches | - |
| 4 | DHCP snooping | Rogue DHCP server; DHCP starvation | Trusted uplinks defined |
| 5 | Dynamic ARP Inspection (DAI) | ARP spoofing / poisoning | DHCP snooping bindings |
| 6 | IP source guard | IP address spoofing | DHCP snooping bindings |
| 7 | BPDU guard, root guard, loop guard | Spanning-tree root takeover; loops from rogue switches | Edge ports identified |
| 8 | Storm control | Broadcast and multicast storms | - |
| 9 | Port isolation (protected ports, private VLANs) | Client-to-client attacks in one VLAN | - |
| 10 | RA guard, DHCPv6 guard | Rogue IPv6 router or DHCPv6 server | - |

Roll out in table order. Items 5 and 6 read the binding table that item 4 builds, so let DHCP
snooping run for at least one lease-renewal period before enabling them.

## 1. See what an access port leaks today

From a Linux laptop on an ordinary user port, before changing anything. Use a port you are
authorised to test.

```bash
IF="eth0"
# Layer 2 control traffic a user port should NOT receive:
#   01:00:0c:cc:cc:cc = CDP, VTP, DTP (Cisco)   01:80:c2:00:00:00 = STP BPDUs   0x88cc = LLDP
sudo tcpdump -i "$IF" -nn -e -c 20 'ether dst 01:00:0c:cc:cc:cc or ether dst 01:80:c2:00:00:00 or ether proto 0x88cc'

# How many DHCP servers answer? More than the expected ones = rogue server or missing snooping
sudo nmap --script broadcast-dhcp-discover -e "$IF"

# IPv6 router advertisements: who claims to be a router on this VLAN?
sudo tcpdump -i "$IF" -nn -c 5 'icmp6 and ip6[40] == 134'
```

| Seen on a user port | Meaning |
| :--- | :--- |
| DTP frames | The port will negotiate a trunk: fix in section 3 |
| STP BPDUs | Normal unless BPDU filter is on, but the port must not *accept* them: section 6 |
| CDP / LLDP with switch model and software version | Information leak; disable on user ports that have no IP phone |
| More than one DHCP server, or an unknown one | Rogue server: section 5 |
| Router advertisements from a host that is not your router | Rogue IPv6 router: section 9 |

## 2. Unused ports

```text
interface range GigabitEthernet1/0/25 - 48
 description UNUSED
 switchport mode access
 switchport access vlan 999
 switchport nonegotiate
 shutdown
!
vlan 999
 name PARKING
```

VLAN 999 has no gateway and is not allowed on any trunk. Check with
`show interfaces status` (look for `disabled`) and `show vlan brief`.

## 3. Access and trunk port hygiene

A Cisco port in the default `dynamic auto` or `dynamic desirable` mode becomes a trunk if the
other end asks (switch spoofing). Double tagging works when an attacker sits in the trunk's
native VLAN.

```text
! Access port: never a trunk, no DTP frames
interface GigabitEthernet1/0/5
 switchport mode access
 switchport access vlan 10
 switchport nonegotiate

! Trunk: static, no DTP, native VLAN unused, only the VLANs needed
interface TenGigabitEthernet1/1/1
 switchport mode trunk
 switchport nonegotiate
 switchport trunk native vlan 998
 switchport trunk allowed vlan 10,20,30

! Global, where supported: tag the native VLAN on all trunks
vlan dot1q tag native
```

- Do not use VLAN 1 for users or management; it cannot be deleted, so leave it empty.
- Set VTP to `transparent` or `off` (`vtp mode transparent`) so a switch with a higher revision
  number cannot rewrite the VLAN database.
- Verify: `show interfaces trunk`, `show interfaces GigabitEthernet1/0/5 switchport` (look for
  *Administrative Mode: static access* and *Negotiation of Trunking: Off*).

## 4. Port security

Limits the number of source MAC addresses on a port.

```text
interface GigabitEthernet1/0/5
 switchport port-security
 switchport port-security maximum 2
 switchport port-security violation restrict
 switchport port-security aging time 2
 switchport port-security aging type inactivity
```

| Violation mode | Effect |
| :--- | :--- |
| `shutdown` (default) | Port goes err-disabled; strongest, most support calls |
| `restrict` | Drops frames from extra MACs, counts and logs the violation |
| `protect` | Drops silently: avoid, you lose the evidence |

A maximum of 2 or 3 allows a phone plus a PC. Port security is not authentication: a MAC address
is easy to copy. Use [802.1X](802-1x-nac-deployment.md) where you need to know *who* is on the port.

Verify: `show port-security`, `show port-security interface GigabitEthernet1/0/5`,
`show port-security address`.

## 5. DHCP snooping, ARP inspection and IP source guard

**DHCP snooping** marks ports as trusted (toward the real DHCP server: uplinks) or untrusted
(everything else). Server messages (OFFER, ACK) arriving on an untrusted port are dropped, and the
switch records each client's MAC, IP, VLAN and port in a binding table.

```text
ip dhcp snooping
ip dhcp snooping vlan 10,20,30
no ip dhcp snooping information option
!
interface TenGigabitEthernet1/1/1
 description UPLINK
 ip dhcp snooping trust
!
interface range GigabitEthernet1/0/1 - 24
 ip dhcp snooping limit rate 15
```

`no ip dhcp snooping information option` stops the switch inserting option 82, which many DHCP
servers and relays reject unless configured for it. Keep it on only if your DHCP design uses it.
Store the binding table off-box (`ip dhcp snooping database <url>`) so it survives a reload;
otherwise clients lose connectivity under DAI until they renew.

**Dynamic ARP Inspection** checks every ARP packet on untrusted ports against the binding table
and drops those whose MAC-to-IP pair does not match.

```text
ip arp inspection vlan 10,20,30
ip arp inspection validate src-mac dst-mac ip
!
interface TenGigabitEthernet1/1/1
 ip arp inspection trust
!
! Hosts with static addresses have no DHCP binding: permit them explicitly
arp access-list STATIC-HOSTS
 permit ip host 10.0.10.5 mac host 0011.2233.4455
ip arp inspection filter STATIC-HOSTS vlan 10
```

**IP source guard** drops IP packets whose source address does not match the binding for that
port.

```text
interface range GigabitEthernet1/0/1 - 24
 ip verify source
```

Verify:

```text
show ip dhcp snooping
show ip dhcp snooping binding
show ip arp inspection vlan 10
show ip arp inspection statistics
show ip verify source
```

Rising `Drops` in the ARP inspection statistics, with log messages such as
`%SW_DAI-4-DHCP_SNOOPING_DENY`, is either an attack or a static host you missed: both are worth
finding.

→ [ARP spoofing and DAI detection (Sigma)](../../detection/sigma/arp-spoofing-dai.md)

## 6. Spanning-tree protections

Without these, any device that sends a superior BPDU becomes the root bridge and traffic for the
VLAN flows through it.

```text
! Set the root deliberately on the core/distribution pair
spanning-tree vlan 1-4094 priority 4096

! Access ports: forward immediately, and shut the port if a BPDU ever arrives
interface range GigabitEthernet1/0/1 - 24
 spanning-tree portfast
 spanning-tree bpduguard enable

! Ports toward switches that must never become root (for example a downstream closet you do not manage)
interface GigabitEthernet1/0/48
 spanning-tree guard root

! Global: protect against unidirectional-link loops
spanning-tree loopguard default

! Bring err-disabled ports back automatically after 5 minutes
errdisable recovery cause bpduguard
errdisable recovery interval 300
```

| Feature | Where | What happens |
| :--- | :--- | :--- |
| BPDU guard | Every edge (PortFast) port | Port goes err-disabled when it receives any BPDU |
| Root guard | Designated ports facing switches that should not be root | Port goes *root-inconsistent* (blocked) while superior BPDUs arrive; recovers by itself |
| Loop guard | Non-designated ports on switch-to-switch links | Port goes *loop-inconsistent* if BPDUs stop arriving, instead of forwarding |
| BPDU filter | Avoid on edge ports | Set on an interface, it stops sending and ignores BPDUs: a loop then goes undetected |

BPDU guard and BPDU filter are opposites in effect: guard is the security control. Do not enable
both on a port.

Verify: `show spanning-tree summary`, `show spanning-tree root`,
`show spanning-tree inconsistentports`, `show interfaces status err-disabled`.

## 7. Storm control

Caps broadcast, multicast or unknown-unicast traffic as a share of port bandwidth.

```text
interface range GigabitEthernet1/0/1 - 24
 storm-control broadcast level 1.00
 storm-control multicast level 2.00
 storm-control action trap
```

Traffic above the level is dropped as soon as the `level` line is applied; `action trap` adds an
SNMP trap, and `action shutdown` err-disables the port instead. Measure normal broadcast and
multicast rates first and set the levels well above them. Verify with `show storm-control`.

## 8. Isolate clients from each other

Most client VLANs need client-to-gateway traffic, not client-to-client. Blocking the latter stops
worm spread and many man-in-the-middle setups inside the VLAN.

| Option | Scope | Note |
| :--- | :--- | :--- |
| Protected port (`switchport protected`) | One switch | Protected ports cannot exchange traffic with each other at Layer 2; simplest |
| Private VLAN (isolated ports + promiscuous uplink) | Across switches | More design work; needs VTP transparent (or VTP version 3) |
| Wireless client isolation | Per SSID | The Wi-Fi equivalent; set on the controller or AP |
| Routed access / small VLANs with ACLs | Per subnet | See [microsegmentation](../../fundamentals/networking/microsegmentation.md) |

Printers, casting devices and peer-to-peer applications break under isolation: put them in their
own VLAN.

## 9. IPv6 first-hop security

Hosts accept IPv6 router advertisements by default even on "IPv4-only" networks, so a rogue RA
makes the attacker the default gateway and DNS server. Apply these even if you have not deployed
IPv6.

```text
ipv6 nd raguard policy HOSTS
 device-role host
!
ipv6 dhcp guard policy CLIENTS
 device-role client
!
interface range GigabitEthernet1/0/1 - 24
 ipv6 nd raguard attach-policy HOSTS
 ipv6 dhcp guard attach-policy CLIENTS
```

- **RA guard** (RFC 6105) drops router advertisements arriving on host ports.
- **DHCPv6 guard** (RFC 7610) drops DHCPv6 server replies arriving on client ports.
- Uplinks toward the real router and DHCPv6 server get a policy with `device-role router` /
  `device-role server`, or no policy.

Verify: `show ipv6 nd raguard policy HOSTS`, `show ipv6 dhcp guard policy CLIENTS`.

## 10. The same controls on other platforms

Feature names differ; the design does not. The keywords below are pointers for searching the
vendor's guide, not complete configuration: confirm exact syntax there (the AOS-CX column was
checked against the CIS benchmark for Aruba CX switches rather than the full command reference).

| Control | Juniper Junos (ELS) | HPE Aruba AOS-CX |
| :--- | :--- | :--- |
| DHCP snooping, ARP inspection, IP source guard | `vlans <name> forwarding-options dhcp-security` with `arp-inspection` and `ip-source-guard` | `dhcpv4-snooping`, `arp inspection`, `ipv4 source-lockdown` |
| BPDU guard on edge ports | `protocols rstp bpdu-block-on-edge` | `spanning-tree bpdu-guard` |
| Root guard | `protocols rstp interface <name> no-root-port` | `spanning-tree root-guard` |
| MAC limit | `switch-options interface <name> interface-mac-limit` | `port-access port-security` with `client-limit` |
| Storm control | `forwarding-options storm-control-profiles`, bound to each interface with `storm-control <profile>` | `rate-limit` per traffic type on the interface |
| RA guard | `forwarding-options access-security router-advertisement-guard` | `nd-snooping` with `nd-snooping ra-guard` on the VLAN |

## Verification checklist

Repeat section 1 from a user port after the rollout.

- [ ] The capture shows no DTP, VTP or CDP frames (LLDP only where phones need it).
- [ ] A test DHCP server on a user port gets no clients (`broadcast-dhcp-discover` shows only the
      real servers).
- [ ] In an authorised test, an ARP reply claiming the gateway's address from a user port is
      dropped and logged by DAI.
- [ ] A host with a manually set address outside its lease cannot pass traffic (IP source guard).
- [ ] Plugging a switch into an access port err-disables the port (BPDU guard), and a log message
      reaches the SIEM.
- [ ] `show interfaces trunk` lists only intended trunks, each with an unused native VLAN.
- [ ] `show spanning-tree root` shows the intended root for every VLAN.
- [ ] A rogue router advertisement sent from a user port is not seen on another user port.
- [ ] Unused ports show `disabled` and sit in the parking VLAN.

ATT&CK relevance: these controls limit **T1557.002** (ARP cache poisoning), **T1557.003** (DHCP
spoofing), **T1040** (network sniffing after a MAC flood or redirect) and **T1200** (hardware
additions such as rogue switches and implants).

## Related

- [ARP spoofing](../../fundamentals/concepts/arp-spoofing.md)
- [MAC address spoofing](../../fundamentals/concepts/mac-address-spoofing.md)
- [Packet sniffing](../../fundamentals/concepts/packet-sniffing.md)
- [DHCP](../../fundamentals/networking/dhcp.md)
- [Microsegmentation](../../fundamentals/networking/microsegmentation.md)
- [ARP spoofing and DAI detection (Sigma)](../../detection/sigma/arp-spoofing-dai.md)
- [802.1X and NAC deployment](802-1x-nac-deployment.md)
- [Perimeter firewall hardening](perimeter-firewall-hardening.md)

## Sources

- [NSA — Network Infrastructure Security Guide](https://media.defense.gov/2022/Jun/15/2003018261/-1/-1/0/CTR_NSA_NETWORK_INFRASTRUCTURE_SECURITY_GUIDE_20220615.PDF)
- [Cisco — Catalyst 9300 Security Configuration Guide (IOS XE 17.x)](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sec/b_1712_sec_9300_cg.html)
- [Cisco — Catalyst 9300 Layer 2 Configuration Guide: Optional Spanning Tree Features](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/lyr2/b_1712_lyr2_9300_cg/configuring_optional_spanning_tree_features.html)
- [Cisco — Catalyst 9300 VLAN Configuration Guide: Configuring VLAN Trunks](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/vlan/b_1712_vlan_9300_cg/configuring_vlan_trunks.html)
- [CIS — Cisco Benchmarks](https://www.cisecurity.org/benchmark/cisco)
- [RFC 6105 — IPv6 Router Advertisement Guard](https://www.rfc-editor.org/rfc/rfc6105)
- [RFC 7610 — DHCPv6-Shield](https://www.rfc-editor.org/rfc/rfc7610)
- [Juniper — Overview of Port Security (DHCP snooping, DAI, IP source guard)](https://www.juniper.net/documentation/us/en/software/junos/security-services/topics/topic-map/overview-port-security.html)
- [Juniper — Using Storm Control to Prevent Network Outages](https://www.juniper.net/documentation/us/en/software/junos/security-services/topics/topic-map/using-storm-control-to-prevent-network-outages.html)
- [HPE Aruba Networking — AOS-CX 10.13 IP Services Guide](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.13/PDF/ip_services_6200.pdf)
- [Nmap — broadcast-dhcp-discover script](https://nmap.org/nsedoc/scripts/broadcast-dhcp-discover.html)
