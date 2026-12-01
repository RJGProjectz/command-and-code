---
title: Fundamentals — SASE, SSE and Zero Trust Network Access (ZTNA)
type: entry
platforms: [Windows, Entra ID]
languages: [PowerShell]
tasks: [Hardening, Administration]
category: Fundamentals
security_domain: Network
author: RJGProjectz
date_created: 2026-11-30
last_updated: 2026-11-30
tags: [sase, sse, ztna, swg, casb, fwaas, zero-trust, remote-access, vpn-replacement, global-secure-access]
aliases: [SASE, secure access service edge, SSE, security service edge, ZTNA, zero trust network access, SWG, secure web gateway, CASB, cloud access security broker, FWaaS, VPN replacement, software-defined perimeter, Entra Private Access, Global Secure Access]
difficulty: intermediate
verified: true
last_verified: 2026-11-30
---

# Fundamentals — SASE, SSE and Zero Trust Network Access (ZTNA)
> **Created**: 2026-11-30T18:30:00Z
> **Last Modified**: 2026-11-30T18:30:00Z
> **Author**: RJGProjectz

A remote-access VPN puts a device **on the network**; what it can reach is then decided by
firewall rules. Zero Trust Network Access (ZTNA) connects a user **to one application** after
checking identity and device state on every request, and never gives the device a route to the
rest of the network. SASE and SSE are the product categories that bundle ZTNA with web and SaaS
security delivered from the cloud.

To harden the VPN you still run, see
[VPN gateway hardening](../../tasks/hardening/vpn-gateway-hardening.md).

## 1. The terms

| Term | Stands for | What it is |
| :--- | :--- | :--- |
| ZTNA | Zero Trust Network Access | Per-application access through a broker that checks user, device and context first |
| SWG | Secure Web Gateway | Proxy for outbound web traffic: URL filtering, malware scanning, TLS inspection |
| CASB | Cloud Access Security Broker | Visibility and policy for SaaS: unsanctioned apps, data controls, tenant restrictions |
| FWaaS | Firewall as a Service | Cloud-delivered network firewall for non-web ports and protocols |
| SSE | Security Service Edge | ZTNA + SWG + CASB (often FWaaS, DLP and browser isolation) from one cloud service |
| SASE | Secure Access Service Edge | SSE **plus** the network side, mainly [SD-WAN](sd-wan.md) |

Gartner introduced SASE in 2019 and SSE in 2021. SSE is "SASE without the WAN": buy it when the
problem is users and applications, not branch connectivity.

## 2. VPN compared with ZTNA

| | Remote-access VPN | ZTNA |
| :--- | :--- | :--- |
| Unit of access | A network (routes to subnets) | One application (host name and port) |
| Decision point | At connect time | Every new session or request; can be re-evaluated mid-session |
| Inputs to the decision | User credentials, sometimes posture | User, group, device compliance, location, risk signals |
| What is on the internet | The gateway's listener | The provider's edge; with outbound-only connectors, nothing of yours |
| Lateral movement after compromise | Whatever the VPN zone's firewall rules allow | Only the applications that user is entitled to |
| Typical failure | Unpatched gateway exploited; flat VPN zone | Stolen session token; over-broad application definitions |

ZTNA does not remove the need to segment the internal network: it only controls the path from the
user to the application.

## 3. How ZTNA works

NIST SP 800-207 names three logical parts. Every product maps to them.

| NIST part | Job | In a typical product |
| :--- | :--- | :--- |
| Policy engine | Decides: allow, deny or step-up | The identity provider's access policy plus the ZTNA service's rules |
| Policy administrator | Sets up or tears down the session | The provider's cloud control plane |
| Policy enforcement point | Carries or blocks the traffic | Client agent on the device, the provider's edge, and a connector next to the application |

Two deployment patterns:

- **Agent-based**: a client on the device captures traffic for defined applications (by host
  name, IP range and port) and tunnels it to the provider. Works for any TCP or UDP protocol and
  can report device posture.
- **Agentless (clientless)**: the user reaches a web application through the provider's reverse
  proxy in a browser. Suits contractors and unmanaged devices; limited to web and browser-rendered
  protocols.

Most services reach private applications through a **connector**: a small service on a server
inside your network that dials **out** to the provider. No inbound firewall rule is needed, so the
application has no listener on the internet to scan or exploit.

## 4. Examples by vendor

| Vendor | Private application access (ZTNA) | Internet and SaaS (SWG / CASB) |
| :--- | :--- | :--- |
| Microsoft | Entra Private Access (private network connectors, Global Secure Access client) | Entra Internet Access; Defender for Cloud Apps |
| Zscaler | Zscaler Private Access (App Connectors) | Zscaler Internet Access |
| Cloudflare | Cloudflare Access (`cloudflared` tunnels) | Cloudflare Gateway |
| Palo Alto Networks | Prisma Access (GlobalProtect app, ZTNA Connector) | Prisma Access |
| Fortinet | FortiGate ZTNA application gateway with FortiClient EMS; FortiSASE | FortiSASE |
| Cisco | Cisco Secure Access | Cisco Secure Access (Umbrella) |

Microsoft's service is called Global Secure Access. It steers traffic with three types of
**traffic forwarding profile** (Microsoft, Private access, Internet access), and access to each private
application is governed by Conditional Access.

## 5. What to get right

| Risk | Control |
| :--- | :--- |
| The identity provider is now the perimeter | Phishing-resistant MFA, device-compliance conditions, sign-in risk policy; protect and monitor identity-provider administrators |
| Stolen session tokens (adversary-in-the-middle phishing, infostealers) | Compliant-device requirement, short session lifetime for sensitive apps, token protection or continuous access evaluation where available |
| "Application" defined as a whole subnet with all ports | Define applications by host name and port; treat wide ranges as temporary during migration and review them |
| Connector servers bridge the provider and the internal network | Dedicated hardened hosts, outbound-only firewall rules, patched, monitored like domain infrastructure |
| Client bypass | Users cannot disable the agent; block direct internet egress from managed networks so traffic must use the service |
| TLS inspection | Needed for web malware and data controls; exclude certificate-pinned and regulated categories (banking, health) and tell users |
| Provider outage or compromise | Decide per application whether to fail open or closed; keep a tested break-glass path; export the provider's logs to your SIEM |
| Legacy and server-initiated protocols | Some (for example remote assistance into the client, older VoIP) need network-level access: keep a small, hardened VPN for them |

## 6. Moving from VPN to ZTNA

1. **Inventory** what VPN users reach today: export firewall or VPN session logs for 30 days and
   group by destination and port.
2. **Publish web applications first**; they are the easiest and usually the bulk of the traffic.
3. **Add client-based access** for RDP, SSH, SMB and database ports, defined per application and
   group.
4. **Run both** for a period, then remove the matching rules from the VPN zone as each application
   moves.
5. **Shrink the VPN** to the legacy cases, or retire it. Every rule removed is reach an attacker
   no longer inherits.

## 7. Check what you have (Windows client)

```powershell
# Legacy VPN profiles still configured on this device, and whether they split-tunnel
Get-VpnConnection -AllUserConnection |
    Select-Object -Property Name, ServerAddress, TunnelType, SplitTunneling, ConnectionStatus

# Which interface is the default route right now (a full-tunnel VPN or ZTNA client shows here)
Get-NetRoute -DestinationPrefix '0.0.0.0/0' |
    Sort-Object -Property RouteMetric |
    Select-Object -Property InterfaceAlias, NextHop, RouteMetric
```

In Microsoft Entra, the Global Secure Access section of the admin centre lists the enabled traffic
forwarding profiles, the private network connectors and their health, and the applications
published through them.

## Related

- [VPN gateway hardening](../../tasks/hardening/vpn-gateway-hardening.md)
- [VPN protocols (IPsec vs SSL/TLS)](vpn.md)
- [SD-WAN architecture and attack surface](sd-wan.md)
- [Microsegmentation](microsegmentation.md)
- [Zero trust architecture](../concepts/zero-trust.md)
- [Proxy servers](../concepts/proxy-servers.md)
- [Conditional Access](../../platforms/microsoft-365/conditional-access.md)

## Sources

- [NIST SP 800-207 — Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)
- [CISA — Zero Trust Maturity Model v2.0](https://www.cisa.gov/sites/default/files/2023-04/zero_trust_maturity_model_v2_508.pdf)
- [CISA — Modern Approaches to Network Access Security](https://www.cisa.gov/resources-tools/resources/modern-approaches-network-access-security)
- [Gartner — Single-Vendor SASE market definition](https://www.gartner.com/reviews/market/single-vendor-sase)
- [Gartner — Security Service Edge market definition](https://www.gartner.com/reviews/market/security-service-edge)
- [Microsoft Learn — What is Global Secure Access?](https://learn.microsoft.com/en-us/entra/global-secure-access/overview-what-is-global-secure-access)
- [Microsoft Learn — Global Secure Access traffic forwarding profiles](https://learn.microsoft.com/en-us/entra/global-secure-access/concept-traffic-forwarding)
- [Microsoft Learn — Microsoft Entra private network connectors](https://learn.microsoft.com/en-us/entra/global-secure-access/concept-connectors)
- [Cloudflare — Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/)
- [Zscaler — What is Zscaler Private Access?](https://help.zscaler.com/zpa/what-zscaler-private-access)
- [Fortinet — FortiOS Administration Guide: Zero Trust Network Access](https://docs.fortinet.com/document/fortigate/7.6.0/administration-guide/855420/zero-trust-network-access)
