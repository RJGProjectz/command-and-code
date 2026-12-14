---
title: Fundamentals — SD-WAN Architecture and Attack Surface
type: entry
platforms: [Azure]
languages: [Bash]
tasks: [Hardening, Administration]
category: Fundamentals
security_domain: Network
author: RJGProjectz
date_created: 2026-11-23
last_updated: 2026-11-23
tags: [sd-wan, wan, overlay, underlay, ipsec, zero-touch-provisioning, local-breakout, cisco-catalyst-sd-wan, fortinet, palo-alto, panorama, azure-virtual-wan]
aliases: [SD-WAN, software-defined WAN, SDWAN, WAN overlay, vManage, vSmart, vBond, FortiManager SD-WAN, Panorama SD-WAN plugin, Prisma SD-WAN, Azure Virtual WAN, direct internet access, local internet breakout]
difficulty: intermediate
verified: true
last_verified: 2026-11-23
---

# Fundamentals — SD-WAN Architecture and Attack Surface
> **Created**: 2026-11-23T03:00:00Z
> **Last Modified**: 2026-11-23T03:00:00Z
> **Author**: RJGProjectz

A software-defined WAN (SD-WAN) builds an encrypted **overlay** between sites on top of any mix of
transports (internet, MPLS, LTE/5G) and steers each application over the best path from a central
controller.

It replaces "every branch backhauls through the data centre over MPLS" with "every branch has
internet circuits and a policy". That moves three things an attacker cares about: branches now sit
directly on the internet, one management system can push configuration to every site, and new
devices join the network automatically. The steps to lock those down are in
[SD-WAN hardening](../../tasks/hardening/sd-wan-hardening.md).

## 1. Traditional WAN vs SD-WAN

| | Traditional WAN | SD-WAN |
| :--- | :--- | :--- |
| Transport | Private MPLS from one carrier | Any transport; several per site |
| Encryption | Often none (trust in the carrier) | IPsec between every site by default |
| Internet access | Backhauled to a central firewall | Often local at the branch ("breakout") |
| Configuration | Per device, by CLI | Central templates and policy pushed to all sites |
| Device onboarding | Staged by an engineer | Zero-touch provisioning (ZTP) over the internet |
| Internet exposure | Few central gateways | Every branch edge, and often the controllers |

## 2. Planes and components

Every product splits the same four jobs, even where one box does more than one of them.

| Plane | Job | Cisco Catalyst SD-WAN | Fortinet Secure SD-WAN | Palo Alto PAN-OS SD-WAN | Azure Virtual WAN |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Management | GUI/API, templates, monitoring | SD-WAN Manager (vManage) | FortiManager, FortiAnalyzer | Panorama with the SD-WAN plugin | Azure Resource Manager, Firewall Manager |
| Control | Distributes routes, policy and keys | SD-WAN Controller (vSmart), OMP | FortiGate itself (BGP on the overlay) | Firewalls run BGP; Panorama pushes the settings | Virtual hub router |
| Orchestration | Authenticates and introduces new devices | SD-WAN Validator (vBond) | FortiZTP / FortiCloud, then FortiManager | ZTP service, then Panorama | Partner automation or integrated NVA in the hub |
| Data | Forwards and encrypts traffic | WAN Edge router | FortiGate | PAN-OS firewall (hub or branch) | Hub VPN gateway, NVA in the hub, partner CPE |

Notes on the table:

- **Cisco** keeps the planes on separate components. Control connections use DTLS or TLS with
  certificates on both ends, plus a signed list of authorized device serial numbers. There is no
  IKE: IPsec keys are distributed over the control plane.
- **Fortinet** has no separate controller: each FortiGate is its own control and data plane, and the
  overlay is IPsec (usually ADVPN) with BGP. FortiManager talks to FortiGates over the FGFM
  protocol on TCP 541.
- **Palo Alto** PAN-OS SD-WAN needs Panorama; its Auto VPN feature builds the IKE/IPsec tunnels
  between hubs and branches. Firewalls connect out to Panorama on TCP 3978. **Prisma SD-WAN** is a
  different product (ION devices, cloud-hosted controller) and is not managed by Panorama.
- **Azure Virtual WAN** is the cloud side of the WAN, not a branch product. Branch SD-WAN devices
  connect to it by IPsec, or the vendor's appliance runs inside the hub as a Network Virtual
  Appliance (NVA).

## 3. Underlay and overlay

- **Underlay**: the circuits you buy. The provider routes them; you do not control or trust them.
- **Overlay**: tunnels between edges across the underlay. Each edge measures loss, latency and
  jitter per tunnel and moves applications between tunnels by policy.
- **Segments**: separate routing tables (VRFs, VPNs, zones) carried inside the overlay, so guest,
  corporate and payment traffic stay apart end to end. On Cisco, VPN 0 is the transport side and
  VPN 512 is out-of-band management; service VPNs carry user traffic.

The MEF 70.2 standard gives vendor-neutral names for these parts: *SD-WAN Edge*, *Underlay
Connectivity Service*, *Tunnel Virtual Connection* and *SD-WAN Virtual Connection*.

## 4. How SD-WAN changes the attack surface

| Surface | Why it matters | Seen in practice |
| :--- | :--- | :--- |
| Management plane (Manager, FortiManager, Panorama) | One login or one API token can change every site | CVE-2024-47575 (FortiManager, missing authentication on FGFM); CVE-2024-0012 (PAN-OS management web interface) |
| Control plane (controllers, key and route distribution) | Whoever joins it can inject routes or receive keys | CVE-2026-20127 (Cisco SD-WAN Controller and Manager authentication bypass, CISA ED 26-03) |
| Device onboarding (ZTP) | A device that is trusted because of its serial number alone can be impersonated | Unknown devices registering to a management server |
| Branch edge on the internet | Each site is now a perimeter; management services on the WAN side are reachable by anyone | Exposed HTTPS/SSH admin interfaces on edge devices |
| Local internet breakout | Traffic no longer passes the central firewall and proxy | Branch users reach the internet with weaker filtering than head office |
| Flat overlay | Any-to-any tunnels let one compromised branch reach all others | Lateral movement between sites |
| Cloud on-ramp | A branch tunnel lands inside the cloud network | Default IPsec policy weaker than the on-premises one |

The management and control planes are the highest-value targets: they are internet-reachable in
many designs, and a compromise there is a compromise of every site at once.

## 5. Local internet breakout

Three common designs, from most to least central:

| Design | Where traffic is inspected | Trade-off |
| :--- | :--- | :--- |
| Backhaul to hub | Central firewall and proxy | Consistent policy; adds latency and hub bandwidth |
| Breakout with on-box security | Next-generation firewall features on the branch edge | Fast; every branch needs licences and the same policy pushed to it |
| Breakout to a cloud security service | Secure web gateway / SSE reached by tunnel from the branch | Consistent policy without backhaul; depends on the service and its tunnels |

Breakout with no inspection (a plain NAT rule to the internet) is the design to look for and
remove.

## 6. Check what you have (Azure Virtual WAN)

```bash
# Virtual WANs and their type (Basic supports site-to-site VPN only; Standard adds firewall and NVA support)
az network vwan list --query "[].{name:name, type:typePropertiesType, rg:resourceGroup}" -o table

# Hubs, and the branch sites that connect to them
az network vhub list --query "[].{hub:name, region:location, prefix:addressPrefix}" -o table
az network vpn-site list --query "[].{site:name, rg:resourceGroup}" -o table
```

These commands come from the `virtual-wan` CLI extension, which installs on first use. For other
vendors, the equivalent inventory is the device list in the management system and its list of
administrators and API tokens.

## Related

- [SD-WAN hardening](../../tasks/hardening/sd-wan-hardening.md)
- [VPN protocols (IPsec vs SSL/TLS)](vpn.md)
- [Microsegmentation](microsegmentation.md)
- [Zero trust architecture](../concepts/zero-trust.md)
- [Azure networking](../../platforms/azure/networking.md)

## Sources

- [NIST SP 800-215 — Guide to a Secure Enterprise Network Landscape](https://csrc.nist.gov/pubs/sp/800/215/final)
- [MEF 70.2 — SD-WAN Service Attributes and Service Framework](https://www.mplify.net/service-standards/overlay/sd-wan/)
- [Cisco — Catalyst SD-WAN Design Guide](https://www.cisco.com/c/en/us/td/docs/solutions/CVD/SDWAN/cisco-sdwan-design-guide.html)
- [Fortinet — SD-WAN Architecture for Enterprise: FortiManager](https://docs.fortinet.com/document/fortigate/7.6.0/sd-wan-architecture-for-enterprise/3458/fortimanager)
- [Palo Alto Networks — About SD-WAN](https://docs.paloaltonetworks.com/sd-wan/getting-started/about-sd-wan)
- [Microsoft Learn — Virtual WAN overview](https://learn.microsoft.com/en-us/azure/virtual-wan/virtual-wan-about)
- [Microsoft Learn — SD-WAN connectivity architecture with Azure Virtual WAN](https://learn.microsoft.com/en-us/azure/virtual-wan/sd-wan-connectivity-architecture)
- [CISA — ED 26-03: Mitigate Vulnerabilities in Cisco SD-WAN Systems](https://www.cisa.gov/news-events/directives/ed-26-03-mitigate-vulnerabilities-cisco-sd-wan-systems)
- [Fortinet PSIRT — FG-IR-24-423 (CVE-2024-47575)](https://www.fortiguard.com/psirt/FG-IR-24-423)
- [Palo Alto Networks — CVE-2024-0012](https://security.paloaltonetworks.com/CVE-2024-0012)
