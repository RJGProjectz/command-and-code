---
title: Harden an SD-WAN Deployment (Cisco, Fortinet, Palo Alto/Panorama, Azure Virtual WAN)
type: workflow
platforms: [Azure]
languages: [Bash]
tasks: [Hardening, Assurance]
category: Workflow
security_domain: Network
author: RJGProjectz
date_created: 2026-11-23
last_updated: 2026-11-23
tags: [sd-wan, wan, hardening, management-plane, control-plane, zero-touch-provisioning, ipsec, local-breakout, segmentation, cisco-catalyst-sd-wan, fortigate, fortimanager, palo-alto, panorama, azure-virtual-wan, known-exploited-vulnerabilities]
aliases: [SD-WAN hardening, secure SD-WAN, vManage hardening, FortiManager hardening, fgfm-deny-unknown, Panorama hardening, permitted-ip, allow-service, pairwise keys, allowaccess, trusthost, secured virtual hub, routing intent, Virtual WAN IPsec policy, ED 26-03, CVE-2026-20127, CVE-2024-47575, CVE-2024-0012]
difficulty: advanced
verified: true
last_verified: 2026-11-23
---

# Harden an SD-WAN Deployment (Cisco, Fortinet, Palo Alto/Panorama, Azure Virtual WAN)
> **Created**: 2026-11-23T03:00:00Z
> **Last Modified**: 2026-11-23T03:00:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: VALIDATE BEFORE EXECUTION**
> Changes to management access, control-plane settings or IPsec policy can cut you off from a site or
> drop every tunnel at once. Check commands here are read-only; configuration snippets are examples.
> Apply changes to one test site first, in a change window, with out-of-band access to the device,
> and push them through the management system's templates rather than by hand. Commands were checked
> against vendor documentation, not run in a lab: confirm syntax for your software release.

**Trigger:** you run, inherit or are about to deploy an SD-WAN, or an advisory names your vendor's
controller or edge software.

**Goal:** nobody outside the management network can reach a management or control interface, only
devices you approved can join, every tunnel uses strong encryption, sites are segmented, and
internet breakout is inspected and logged.

Background: [SD-WAN architecture and attack surface](../../fundamentals/networking/sd-wan.md).

| # | Control | Stops |
| :--- | :--- | :--- |
| 1 | Management and control interfaces not reachable from the internet | Exploitation of controller and management CVEs |
| 2 | MFA, least-privilege roles, source-IP limits for administrators and API tokens | Stolen-credential takeover of every site |
| 3 | Device allowlist and authenticated onboarding | Rogue device joining the overlay |
| 4 | No management services on WAN-facing edge interfaces | Direct attack on each branch |
| 5 | Strong IPsec settings and key rotation | Decryption or downgrade of site traffic |
| 6 | Segmentation inside the overlay | Lateral movement between sites |
| 7 | Inspection on local internet breakout | Unfiltered branch internet access |
| 8 | Logs to the SIEM, firmware patched against known-exploited CVEs | Undetected compromise |

## 1. Find what is exposed

List every management, control and orchestration address (cloud-hosted ones included) and test
them from an internet host you control. Scan only addresses your organization owns.

```bash
# Run from OUTSIDE your network. TARGETS = your own controller / manager / edge WAN addresses.
TARGETS="192.0.2.10 192.0.2.11"
# 22 SSH, 443/8443 web admin, 830 NETCONF, 541 FortiManager FGFM, 3978 Panorama
nmap -Pn -sT -p 22,443,830,541,3978,8443 --open ${TARGETS}
```

| Result | Meaning |
| :--- | :--- |
| Web admin, SSH or NETCONF open to any source | Fix first (section 2) |
| TCP 541 (FortiManager) or TCP 3978 (Panorama) open to any source | Limit to the public addresses of your own sites where you can; apply section 3 |
| Cisco control ports open (DTLS from UDP 12346, TLS from TCP 23456) | Expected for controllers that edges reach over the internet; allowlist peer addresses where they are known |

## 2. Lock down the management plane

The same five rules apply to every product:

1. Management interfaces live on a dedicated management network, reached through a jump host or
   VPN. CISA BOD 23-02 sets this bar for US federal agencies; it is a sound bar for everyone.
2. Administrators sign in through SSO with MFA. Local accounts are for break-glass only.
3. Roles follow least privilege: read-only for monitoring, template push for few.
4. Each administrator account and API token is limited to known source addresses.
5. The default administrator account and the default web certificate are replaced.

| Product | Where to set it |
| :--- | :--- |
| Cisco Catalyst SD-WAN | Controllers' transport side (VPN 0) behind a firewall with peer allowlists; never expose 443, 22 or 830 to the internet; management in VPN 512. RBAC, SSO and MFA on SD-WAN Manager; AAA order TACACS/RADIUS first, local last; short session timeouts; replace the self-signed web certificate |
| Fortinet | No administrative `allowaccess` on internet-facing interfaces; `trusthost` entries on every admin account; admin profiles; MFA; rename the default admin; non-default admin ports; local-in policies in front of management services |
| Palo Alto / Panorama | Management interface on an isolated network behind a bastion host; **Permitted IP Addresses** list; no management services in Interface Management profiles on untrusted zones; admin role profiles; MFA through SAML or RADIUS; replace the default admin account and certificate |
| Azure Virtual WAN | Entra ID roles scoped to the network resource groups, PIM for Network Contributor, Conditional Access for Azure management |

Read-only checks:

```text
# FortiGate (FortiOS 7.x)
get system status
config system interface        # then: show  -> review "set allowaccess" on each WAN interface
config system admin            # then: show  -> every account should have trusthost1..10 set

# Palo Alto firewall or Panorama (operational mode)
show interface management
show admins all
# configuration mode
show deviceconfig system permitted-ip
```

FortiGate example: ping only on the WAN interface, and an administrator limited to the management
subnet.

```text
config system interface
    edit "wan1"
        set allowaccess ping
    next
end
config system admin
    edit "netadmin"
        set trusthost1 192.0.2.0 255.255.255.0
    next
end
```

## 3. Control plane and device onboarding

A device should join only if it is on your list **and** proves its identity.

| Product | Control |
| :--- | :--- |
| Cisco | Certificates on every component plus the signed authorized serial-number list. Keep unused serials in *Invalid* or *Staging*, not *Valid*. Renew certificates before expiry: an expired certificate drops control connections |
| Fortinet | FortiManager accepts FortiGates over FGFM (TCP 541). CVE-2024-47575 was missing authentication in that service. Patch, limit TCP 541 to your sites, and set `fgfm-deny-unknown` so devices with unknown serial numbers cannot register |
| Palo Alto | Firewalls connect to Panorama on TCP 3978. Since PAN-OS 10.1 a device registration authentication key is needed to add a firewall. Custom certificates can replace the predefined ones for Panorama-to-firewall authentication |
| Zero-touch provisioning (all) | The vendor cloud redirects a factory-default device to your management system by serial number or claim key. Protect the vendor portal account with MFA, review who can claim devices, and remove decommissioned serials |

```text
# FortiManager: refuse registration from serial numbers that are not already in the device list
config system global
    set fgfm-deny-unknown enable
end
```

With `fgfm-deny-unknown` enabled, add each new FortiGate's serial number to FortiManager before it
is installed, or it cannot register.

```text
# Cisco IOS XE SD-WAN edge
show sdwan control connections
show sdwan control local-properties
show sdwan certificate validity

# Palo Alto firewall
show panorama-status
```

## 4. Remove management services from WAN-facing interfaces

Every branch edge is on the internet. Its WAN interface should answer tunnel traffic and nothing
else.

```text
! Cisco IOS XE SD-WAN: services accepted on the transport tunnel interface
sdwan
 interface GigabitEthernet0/0/0
  tunnel-interface
   no allow-service sshd
   no allow-service netconf
   no allow-service https
```

- Cisco: `allow-service` defaults differ between releases, so check what is on rather than assume.
  DHCP, DNS, NTP and STUN cannot be turned off, and `allow-service all` overrides the individual
  settings.
- Fortinet: `allowaccess` on WAN members as in section 2; disable HTTP and Telnet everywhere.
- Palo Alto: no Interface Management profile that permits HTTPS or SSH on an internet-facing
  interface.

## 5. Encryption and key rotation

| Product | Setting |
| :--- | :--- |
| Cisco | Data plane is IPsec with AES-256-GCM. Rekey default is 86400 seconds (`security ipsec rekey`). Turn on pairwise keys (`security ipsec pairwise-keying`) so each pair of tunnel endpoints has its own keys; it is off by default and needs a reboot |
| Fortinet | IKEv2 with AES-256-GCM and DH group 20 or 21. Remove proposals using DH groups 1, 2, 5 and 14. Prefer certificates; if you keep pre-shared keys, use long random ones, different per tunnel |
| Palo Alto | Auto VPN uses pre-shared keys by default; certificate authentication is available from SD-WAN plugin 3.2.0 and must be the same type across a VPN cluster. Use IKEv2 with AES-256-GCM and DH group 20 |
| Azure Virtual WAN | The default site-to-site policies include DH Group 2 in phase 1. Set a custom IPsec policy on each link: IKEv2, GCMAES256, DH group ECP384, PFS ECP384 |

```text
! Cisco IOS XE SD-WAN
security
 ipsec
  rekey 86400
  pairwise-keying
```

```bash
# Azure Virtual WAN: protocol and custom IPsec policy per site link (empty ipsec = default policy in use)
RG="rg-network"; GW="hub1-vpngw"
az network vpn-gateway connection list --resource-group "$RG" --gateway-name "$GW" \
  --query "[].{conn:name, links:vpnLinkConnections[].{link:name, ike:vpnConnectionProtocolType, ipsec:ipsecPolicies}}" -o json
```

```text
# Tunnel state after any crypto change
show sdwan ipsec outbound-connections      (Cisco; with pairwise keys: show sdwan ipsec pwk outbound-connections)
show sdwan bfd sessions                    (Cisco)
diagnose vpn ike gateway list              (FortiGate)
get vpn ipsec tunnel summary               (FortiGate)
show vpn ike-sa                            (Palo Alto)
show vpn ipsec-sa                          (Palo Alto)
```

## 6. Segment the overlay

- Put each trust level (corporate, guest, IoT/OT, payment, management) in its own segment: service
  VPNs on Cisco, VRFs or separate SD-WAN zones with policies on Fortinet, zones on Palo Alto.
- Default to hub-and-spoke reachability. Allow branch-to-branch only for the applications that
  need it (voice, for example), not for everything.
- Keep the management segment out of the user overlay (Cisco VPN 512 is not carried in the
  overlay).
- Inter-segment traffic passes a firewall policy, not a route leak.

See [microsegmentation](../../fundamentals/networking/microsegmentation.md) for the rollout method.

## 7. Inspect local internet breakout

| Product | What to check |
| :--- | :--- |
| Fortinet | Firewall policies reference the SD-WAN zone, not single members. Security profiles are set per policy, so confirm the internet policy on every branch carries them |
| Palo Alto | Direct internet access needs a Security policy rule to `zone-internet`; attach the same security profiles used at the hub, or send internet traffic to a Prisma Access hub |
| Cisco | Enable the edge's security features for breakout traffic, or tunnel it to a cloud security service |
| Azure Virtual WAN | Use a secured virtual hub with routing intent: the Internet and Private traffic policies send traffic through Azure Firewall, an NVA or a SaaS security service in the hub |

```bash
# Azure: hubs with no firewall or security partner attached
az graph query -q "resources
| where type =~ 'microsoft.network/virtualhubs'
| project name, resourceGroup,
    firewall = tostring(properties.azureFirewall.id),
    partner = tostring(properties.securityPartnerProvider.id)
| where isempty(firewall) and isempty(partner)" --query data -o table

# Routing intent on a hub (empty output = traffic is not forced through the hub's security service)
az network vhub routing-intent list --resource-group "$RG" --vhub "hub1" -o table
```

`az graph` needs the `resource-graph` extension; the `vhub` commands need `virtual-wan`.

```text
# Path and policy state
diagnose sys sdwan health-check            (FortiGate)
diagnose sys sdwan member                  (FortiGate)
show sdwan connection all                  (Palo Alto)
show sdwan path-monitor stats vif sdwan.1  (Palo Alto; use your SD-WAN virtual interface)
```

## 8. Logging and patching

Send these to the SIEM from the management system **and** from the edges:

- Administrator logins, failed logins and configuration changes (on Palo Alto: System logs and
  administrator activity through Log Forwarding; `show log config` on the device).
- Device joins, certificate changes and new control connections.
- Tunnel up/down and IKE failures.
- Traffic and threat logs for local breakout.

```bash
# Azure: diagnostic settings on the hub VPN gateway
# (categories: GatewayDiagnosticLog, TunnelDiagnosticLog, RouteDiagnosticLog, IKEDiagnosticLog)
GWID=$(az network vpn-gateway list --resource-group "$RG" --query "[0].id" -o tsv)
az monitor diagnostic-settings list --resource "$GWID" -o table
```

Patching: controllers, management servers and edges are internet-facing appliances and are
exploited within days of disclosure. Subscribe to the vendor's security advisories, track the CISA
Known Exploited Vulnerabilities catalogue, and keep a tested upgrade path for the management plane.

| Advisory | Affects | Action |
| :--- | :--- | :--- |
| CISA ED 26-03 (CVE-2026-20127, CVE-2022-20775) | Cisco SD-WAN Controller and Manager | Patch; follow the supplemental hunt and hardening guidance |
| CVE-2024-47575 | FortiManager | Patch; restrict TCP 541; `fgfm-deny-unknown` |
| CVE-2024-0012, CVE-2024-9474, CVE-2025-0108 | PAN-OS management web interface | Patch; restrict management access to trusted internal addresses |

If a management or control component was exposed while vulnerable, treat it as compromised until
the vendor's hunt guidance says otherwise: review administrator accounts, API tokens, templates
and device lists for changes you did not make.

## Verification checklist

- [ ] The outside-in scan in section 1 shows no web admin, SSH or NETCONF port on any controller,
      manager or edge.
- [ ] Every administrator signs in with MFA; local accounts are documented break-glass accounts.
- [ ] Every admin account and API token has a source-address restriction.
- [ ] The device list in the management system matches the asset inventory; no unknown serials.
- [ ] No tunnel uses DH group 1, 2, 5 or 14, 3DES or SHA-1.
- [ ] A host in the guest segment at one branch cannot reach a corporate host at another.
- [ ] A test download of the EICAR file from a branch on local breakout is blocked and logged.
- [ ] Administrator logins and configuration changes from the management system appear in the SIEM.
- [ ] Firmware on management, control and edge components is at a release with no open
      known-exploited CVE.

ATT&CK relevance: these controls limit **T1190** (exploit public-facing application) and **T1133**
(external remote services) against controllers and edges, **T1078** (valid accounts) on the
management plane, and **T1599** (network boundary bridging) from a compromised edge.

## Related

- [SD-WAN architecture and attack surface](../../fundamentals/networking/sd-wan.md)
- [VPN protocols (IPsec vs SSL/TLS)](../../fundamentals/networking/vpn.md)
- [Microsegmentation](../../fundamentals/networking/microsegmentation.md)
- [Azure networking](../../platforms/azure/networking.md)
- [Azure and Entra ID security baseline](cloud-azure-security-baseline.md)
- [Restrict outbound traffic per service](per-service-egress-control.md)

## Sources

- [Cisco Catalyst SD-WAN Hardening Guide](https://sec.cloudapps.cisco.com/security/center/resources/Cisco-Catalyst-SD-WAN-HardeningGuide)
- [Cisco — IOS XE SD-WAN security commands](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/iosxe/qualified-cli-command-reference-guide/m-security-commands.html)
- [Cisco — IOS XE SD-WAN tunnel interface commands](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/iosxe/qualified-cli-command-reference-guide/m-sdwan-tunnel-interface-cmds.html)
- [Cisco — IPsec pairwise keys](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/configuration/security/ios-xe-17/security-book-xe/ipsec-pairwise-keys.html)
- [CISA — ED 26-03: Mitigate Vulnerabilities in Cisco SD-WAN Systems](https://www.cisa.gov/news-events/directives/ed-26-03-mitigate-vulnerabilities-cisco-sd-wan-systems)
- [CISA — Supplemental Direction ED 26-03: Hunt and Hardening Guidance](https://www.cisa.gov/news-events/directives/supplemental-direction-ed-26-03-hunt-and-hardening-guidance-cisco-sd-wan-systems)
- [Fortinet — FortiOS 7.6 Best Practices: Hardening](https://docs.fortinet.com/document/fortigate/7.6.0/best-practices/555436/hardening)
- [Fortinet — CLI troubleshooting cheat sheet](https://docs.fortinet.com/document/fortigate/7.4.0/cli-troubleshooting-cheat-sheet/420966/cli-troubleshooting-cheat-sheet)
- [Fortinet — Configuring firewall policies for SD-WAN](https://docs.fortinet.com/document/fortigate/7.6.0/administration-guide/798274/configuring-firewall-policies-for-sd-wan)
- [Fortinet PSIRT — FG-IR-24-423 (CVE-2024-47575)](https://www.fortiguard.com/psirt/FG-IR-24-423)
- [Palo Alto Networks — Administrative access best practices](https://docs.paloaltonetworks.com/best-practices/10-1/administrative-access-best-practices/administrative-access-best-practices/deploy-administrative-access-best-practices)
- [Palo Alto Networks — SD-WAN troubleshooting (CLI)](https://docs.paloaltonetworks.com/sd-wan/administration/troubleshooting)
- [Palo Alto Networks — Plan your topology for SD-WAN with Auto VPN](https://docs.paloaltonetworks.com/sd-wan/administration/enable-sd-wan-with-auto-vpn/plan-your-topology-for-sd-wan-with-auto-vpn/plan-your-topology-for-sd-wan-with-auto-vpn-pan-os)
- [Palo Alto Networks — CVE-2024-0012](https://security.paloaltonetworks.com/CVE-2024-0012) · [CVE-2025-0108](https://security.paloaltonetworks.com/CVE-2025-0108)
- [Microsoft Learn — Virtual WAN IPsec policies](https://learn.microsoft.com/en-us/azure/virtual-wan/virtual-wan-ipsec)
- [Microsoft Learn — Routing intent and routing policies](https://learn.microsoft.com/en-us/azure/virtual-wan/how-to-routing-policies)
- [Microsoft Learn — What is a secured virtual hub?](https://learn.microsoft.com/en-us/azure/firewall-manager/secured-virtual-hub)
- [Microsoft Learn — Virtual WAN monitoring data reference](https://learn.microsoft.com/en-us/azure/virtual-wan/monitor-virtual-wan-reference)
- [CISA — BOD 23-02: Mitigating the Risk from Internet-Exposed Management Interfaces](https://www.cisa.gov/news-events/directives/binding-operational-directive-23-02)
- [CISA — Guidance and Strategies to Protect Network Edge Devices](https://www.cisa.gov/resources-tools/resources/guidance-and-strategies-protect-network-edge-devices)
- [CISA — Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
