---
title: Harden a Remote-Access VPN Gateway (IPsec/IKEv2 and SSL VPN)
type: workflow
platforms: [Linux, Windows, Azure]
languages: [Bash, PowerShell]
tasks: [Hardening, Assurance]
category: Workflow
security_domain: Network
author: RJGProjectz
date_created: 2026-11-30
last_updated: 2026-11-30
tags: [vpn, remote-access, ipsec, ikev2, ssl-vpn, hardening, mfa, split-tunnel, edge-device, strongswan, fortigate, globalprotect, azure-vpn-gateway, known-exploited-vulnerabilities]
aliases: [VPN hardening, VPN gateway hardening, remote access VPN hardening, SSL VPN hardening, IKEv2 crypto profile, VPN MFA, split tunnelling, always-on VPN, VPN concentrator, GlobalProtect hardening, FortiGate SSL VPN, Ivanti Connect Secure, Citrix Bleed, point-to-site VPN]
difficulty: advanced
verified: true
last_verified: 2026-11-30
---

# Harden a Remote-Access VPN Gateway (IPsec/IKEv2 and SSL VPN)
> **Created**: 2026-11-30T18:00:00Z
> **Last Modified**: 2026-11-30T18:00:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: VALIDATE BEFORE EXECUTION**
> Changing authentication, crypto proposals or tunnel routing on a VPN gateway can disconnect every
> remote user, including you. Check commands here are read-only; configuration snippets are
> examples. Test with one pilot group, in a change window, with a second way into the gateway.
> Commands were checked against vendor documentation, not run in a lab: confirm syntax for your
> software release.

**Trigger:** you run or inherit a remote-access VPN, an advisory names your gateway product, or an
audit asks how remote users reach the internal network.

**Goal:** the gateway exposes only its tunnel service to the internet, every user proves identity
with a certificate or MFA, tunnels use strong cryptography, a connected user reaches only what
their role needs, and logins and configuration changes are in the SIEM.

Background: [VPN protocols](../../fundamentals/networking/vpn.md) ·
[SASE, SSE and ZTNA](../../fundamentals/networking/sase-ztna.md) (the per-application alternative).

| # | Control | Stops |
| :--- | :--- | :--- |
| 1 | Only the tunnel service is reachable from the internet | Exploitation of admin-interface and portal CVEs |
| 2 | Certificate or SSO + MFA for every user; no shared or local accounts | Password spraying and stolen-password logins |
| 3 | IKEv2 / TLS 1.2+ with strong suites only | Downgrade and offline pre-shared-key cracking |
| 4 | Full tunnel by default; device posture check | Unfiltered internet on a connected laptop; unmanaged devices |
| 5 | VPN users land in their own zone with per-group rules | Lateral movement from one compromised laptop |
| 6 | Session limits and lockout | Long-lived stolen sessions; unlimited guessing |
| 7 | Logs to the SIEM | Undetected account or gateway compromise |
| 8 | Emergency patch process for the gateway | Mass exploitation of edge-device vulnerabilities |

## 1. Find what is exposed

Scan your own gateway from an internet host you control. Scan only addresses your organization
owns.

```bash
# Run from OUTSIDE your network. GW = your own VPN gateway address.
GW="192.0.2.20"
# TCP: 443/10443/8443 SSL VPN and web admin, 22 SSH, 4443/4433 vendor admin ports
nmap -Pn -sT -p 22,80,443,4433,4443,8443,10443 --open "$GW"
# UDP: 500 IKE, 4500 IPsec NAT-T, 1194 OpenVPN, 51820 WireGuard (needs root)
sudo nmap -Pn -sU -p 500,1194,4500,51820 "$GW"

# Does the gateway still answer IKEv1? (ike-scan sends IKEv1 Main Mode by default)
sudo ike-scan "$GW"
# IKEv1 Aggressive Mode with a pre-shared key leaks a hash that can be cracked offline
sudo ike-scan --aggressive --id=test "$GW"
```

| Result | Meaning |
| :--- | :--- |
| Web admin, SSH or a vendor admin port open to any source | Fix first (section 2) |
| IKEv1 handshake returned | Disable IKEv1; move peers to IKEv2 (section 4) |
| Aggressive Mode handshake returned | Disable now; rotate the pre-shared key |
| Web portal offers features you do not use (clientless/web-mode VPN, file browser) | Turn them off: each one is attack surface |

## 2. Keep the management plane off the internet

1. Administrative interfaces (web, SSH, API) listen only on a management network reached through
   a jump host. CISA BOD 23-02 requires US federal civilian agencies to take such interfaces off
   the internet or put them behind a zero-trust policy enforcement point.
2. The VPN service and the admin interface do not share a port or an interface where the product
   lets you separate them.
3. Administrators sign in with SSO and MFA; the built-in admin account is renamed or disabled and
   kept for break-glass.
4. Admin accounts are limited to known source addresses.

Per-product settings (FortiGate `allowaccess` and `trusthost`, Palo Alto Permitted IP Addresses and
Interface Management profiles) are in
[SD-WAN hardening, section 2](sd-wan-hardening.md#2-lock-down-the-management-plane): the same
devices usually do both jobs.

## 3. Authenticate users with certificates and MFA

| Rule | Why |
| :--- | :--- |
| Machine or user certificate **plus** SSO with MFA (SAML or RADIUS) | A password alone is one phish or one spray away from network access |
| No local user accounts on the gateway for VPN login | They bypass MFA and joiner/leaver processes |
| Authorise by directory group, not "any authenticated user" | A valid account is not the same as an approved remote user |
| Phishing-resistant MFA (FIDO2, certificate) for administrators and high-risk roles | Push and one-time codes are relayed by adversary-in-the-middle kits |
| Revoke on leave: disable the account **and** revoke the certificate | Certificates outlive passwords |
| Unique long random pre-shared keys per peer, only where certificates are impossible | A shared PSK across peers is one leak from compromise |

strongSwan (`/etc/swanctl/swanctl.conf`): IKEv2 gateway that proves itself with a certificate and
requires EAP-TLS client certificates.

```text
connections {
    remote-access {
        version = 2
        proposals = aes256gcm16-prfsha384-ecp384
        send_cert = always
        pools = ra-pool
        local {
            auth = pubkey
            certs = vpn-gw.pem
            id = vpn.example.com
        }
        remote {
            auth = eap-tls
            eap_id = %any
        }
        children {
            remote-access {
                local_ts = 10.20.0.0/16
                esp_proposals = aes256gcm16-ecp384
            }
        }
    }
}
pools {
    ra-pool {
        addrs = 10.99.0.0/24
        dns = 10.20.0.53
    }
}
```

Use `auth = eap-radius` in the `remote` section to hand authentication to a RADIUS server that
enforces MFA. Load and review with `swanctl --load-all`, `swanctl --list-conns` and
`swanctl --list-sas`.

Azure VPN Gateway point-to-site: check which authentication types and protocols are enabled.
Microsoft Entra ID authentication (OpenVPN protocol) brings Conditional Access and MFA; certificate
and RADIUS authentication are also available.

```bash
RG="rg-network"; GW="vnet-gw1"
az network vnet-gateway show --resource-group "$RG" --name "$GW" \
  --query "vpnClientConfiguration.{protocols:vpnClientProtocols, auth:vpnAuthenticationTypes, pool:vpnClientAddressPool.addressPrefixes, customIpsec:vpnClientIpsecPolicies}" -o json
```

## 4. Allow strong cryptography only

| Setting | Use | Remove |
| :--- | :--- | :--- |
| Key exchange | IKEv2 | IKEv1 (Main and Aggressive Mode) |
| Encryption | AES-256-GCM (AES-128-GCM acceptable) | DES, 3DES, AES-CBC without a strong integrity algorithm |
| Integrity / PRF | SHA-384 or SHA-256 | MD5, SHA-1 |
| Diffie-Hellman | Group 19, 20 or 21 (ECP); group 15 or 16 if ECP is unavailable | Groups 1, 2 and 5; plan to retire group 14 |
| Perfect forward secrecy | On, same group as IKE | Off |
| SSL VPN | TLS 1.2 minimum, TLS 1.3 preferred, AEAD suites | SSL 3.0, TLS 1.0, TLS 1.1, RC4, CBC suites |
| Gateway certificate | Issued by a CA the clients trust; clients validate the name | Self-signed with "accept anyway" |

Windows built-in IKEv2 client: the default proposals include weak groups, so set a custom policy
on each VPN profile (or push the same values with an Intune VPN profile).

```powershell
# Read current settings
Get-VpnConnection -AllUserConnection |
    Select-Object -Property Name, ServerAddress, TunnelType, AuthenticationMethod, SplitTunneling

# Enforce AES-256-GCM, SHA-384 and ECP384 on one profile
Set-VpnConnectionIPsecConfiguration -ConnectionName 'Corp VPN' -AllUserConnection `
    -AuthenticationTransformConstants GCMAES256 -CipherTransformConstants GCMAES256 `
    -EncryptionMethod GCMAES256 -IntegrityCheckMethod SHA384 `
    -DHGroup ECP384 -PfsGroup ECP384 -PassThru -Force
```

The gateway must offer the same suite, or the client fails with a policy-match error (Windows
error 13868). Microsoft documents the accepted values for each parameter but not every
combination, so test one client against your gateway before rolling the profile out.

FortiGate (IPsec dial-up phase 1, and the SSL VPN minimum TLS version on releases that still have
SSL VPN):

```text
config vpn ipsec phase1-interface
    edit "ra-ikev2"
        set ike-version 2
        set proposal aes256gcm-prfsha384
        set dhgrp 20 21
    next
end
config vpn ssl settings
    set ssl-min-proto-ver tls1-2
end
```

Fortinet removed SSL VPN tunnel mode in FortiOS 7.6.3 and directs customers to IPsec VPN; plan
that migration rather than hardening a feature that is going away.

## 5. Tunnel routing and device posture

- **Full tunnel by default.** With split tunnelling the laptop's internet traffic skips your web
  filtering, and the laptop bridges the internet and the internal network. Allow split tunnelling
  only for named, high-volume services (for example the Microsoft 365 Optimize endpoints), and
  document each exception.
- **DNS goes through the tunnel**, so internal names do not leak to the local resolver.
- **Always-on** for managed devices: the tunnel comes up before the user signs in, and the device
  has no network access when it is down.
- **Posture check before access**: managed device, disk encryption on, EDR running, OS patch level
  (Palo Alto HIP checks, FortiClient EMS security posture tags, Cisco Secure Client posture, Intune compliance
  through Conditional Access). Unmanaged devices get a browser-published application or nothing.

```powershell
# Windows: which profiles use split tunnelling, and which routes they add
Get-VpnConnection -AllUserConnection | Where-Object -Property SplitTunneling -EQ -Value $true |
    Select-Object -Property Name, ServerAddress, Routes
```

## 6. Limit what a connected user can reach

- The VPN address pool is its own firewall zone. There is no "VPN to internal: any/any" rule.
- Rules are written per directory group: a finance user reaches the finance application; only
  administrators reach management networks, and from a jump host rather than their laptop.
- Block client-to-client traffic inside the pool.
- Block SMB, RDP and WinRM from the pool to workstations: remote users rarely need them, and
  ransomware operators do.
- Applications that only need HTTPS are candidates to move off the VPN to
  [ZTNA](../../fundamentals/networking/sase-ztna.md).

See [microsegmentation](../../fundamentals/networking/microsegmentation.md) and
[restricting outbound traffic per service](per-service-egress-control.md).

## 7. Session limits and lockout

| Setting | Starting value |
| :--- | :--- |
| Idle timeout | 30 minutes or less |
| Maximum session length before re-authentication | 8 to 12 hours |
| Concurrent sessions per user | 1 |
| Lockout | Enforced at the identity provider (smart lockout); on the gateway, block the source address after repeated failures |
| Source restrictions | Block anonymiser and hosting-provider ranges and countries with no staff, where the product supports it |

Lockout on the gateway alone lets an attacker lock out real users. Prefer lockout and risk-based
sign-in policy at the identity provider.

## 8. Logging and detection

Forward from the gateway to the SIEM:

- Every authentication success and failure: user, source address, assigned tunnel address, device
  certificate or posture result.
- Session start and end with duration and bytes.
- Administrator logins and every configuration change.
- System events: service crashes, new local accounts, firmware changes, failed integrity checks.

```bash
# Azure VPN Gateway: are diagnostic logs enabled?
# (categories include GatewayDiagnosticLog, IKEDiagnosticLog and P2SDiagnosticLog)
GWID=$(az network vnet-gateway show --resource-group "$RG" --name "$GW" --query id -o tsv)
az monitor diagnostic-settings list --resource "$GWID" -o table
```

```text
swanctl --list-sas                               (strongSwan: active sessions)
execute vpn sslvpn list                          (FortiGate: SSL VPN sessions)
diagnose vpn ike gateway list                    (FortiGate: IKE sessions)
show global-protect-gateway current-user         (Palo Alto: connected GlobalProtect users)
show vpn-sessiondb anyconnect                    (Cisco ASA: remote-access sessions)
```

What to alert on: a success right after many failures, one account from two countries, logins
outside the user's normal hours, a new device for a privileged user, and any configuration change
outside a change window.

→ [Brute force and password spraying (SPL)](../../detection/spl/brute-force.md) ·
[Logon and identity (KQL)](../../detection/kql/logon-identity.md) ·
[Failed authentication investigation](../investigation/failed-authentication.md) ·
[Account compromise response](../incident-response/account-compromise.md)

## 9. Patch the gateway as an emergency

VPN gateways and other edge devices appear again and again in the CISA Known Exploited
Vulnerabilities (KEV) catalogue. Attackers scan for a new flaw within days of disclosure, often
before a patch.

| Example | Product | Flaw |
| :--- | :--- | :--- |
| CVE-2023-46805, CVE-2024-21887, CVE-2025-0282 | Ivanti Connect Secure | Authentication bypass, command injection, buffer overflow |
| CVE-2024-3400 | Palo Alto PAN-OS GlobalProtect | Unauthenticated command injection |
| CVE-2022-42475, CVE-2023-27997, CVE-2024-21762 | Fortinet FortiOS SSL VPN | Pre-authentication memory corruption |
| CVE-2023-4966, CVE-2025-5777 | Citrix NetScaler Gateway | Session-token memory leak ("Citrix Bleed") |
| CVE-2025-20333, CVE-2025-20362 | Cisco ASA / FTD VPN web server | Code execution by an authenticated VPN user, and missing authorization; chained in attacks (CISA ED 25-03) |
| CVE-2024-40766 | SonicWall SonicOS | Improper access control in management access |

Process:

1. Subscribe to the vendor's security advisories and to KEV updates. Name an owner.
2. Set a service level for the gateway that is shorter than the general patch cycle: KEV-listed
   or actively exploited flaws are mitigated in hours and patched in days.
3. Keep a tested upgrade path: a standby unit or a maintenance window you can call at short notice.
4. If the gateway was exposed while vulnerable, patching is not enough. Run the vendor's integrity
   check, review accounts and configuration for changes, and rotate every secret the device held
   (local passwords, pre-shared keys, the directory bind account, certificates and private keys).
   Session tokens stolen before the patch stay valid until sessions are cleared.
5. Replace devices that are past end of support: they receive no fixes.

See [vulnerability management](../../fundamentals/concepts/vulnerability-management.md).

## Verification checklist

- [ ] The outside-in scan in section 1 shows only the tunnel service; no admin interface, no IKEv1.
- [ ] A test account without MFA or without a certificate cannot connect.
- [ ] A disabled directory account is refused even with a valid certificate.
- [ ] A client offering only DH group 2 or 3DES fails to connect.
- [ ] From a connected standard-user laptop, a port scan of a server network shows only the
      approved application ports, and other VPN clients do not answer.
- [ ] With the tunnel up, the laptop's public address is the organization's (full tunnel).
- [ ] A VPN login, a failed login and an administrator configuration change each appear in the
      SIEM within minutes.
- [ ] The gateway firmware has no open KEV-listed CVE, and the device is within vendor support.

ATT&CK relevance: these controls limit **T1133** (external remote services) and **T1190** (exploit
public-facing application) against the gateway, **T1078** (valid accounts) and **T1110.003**
(password spraying) against its users, and **T1021** (remote services) from a connected client.

## Related

- [VPN protocols (IPsec vs SSL/TLS)](../../fundamentals/networking/vpn.md)
- [SASE, SSE and ZTNA](../../fundamentals/networking/sase-ztna.md)
- [SD-WAN hardening](sd-wan-hardening.md)
- [WireGuard VPN deployment](../administration/wireguard-vpn-deployment.md)
- [Conditional Access](../../platforms/microsoft-365/conditional-access.md)
- [Authentication, MFA and SSO](../../fundamentals/concepts/authentication-mfa-sso.md)
- [PKI, CAs and revocation](../../fundamentals/identity/pki.md)

## Sources

- [NSA/CISA — Selecting and Hardening Remote Access VPN Solutions (CISA announcement and link)](https://www.cisa.gov/news-events/alerts/2021/09/28/cisa-and-nsa-release-guidance-selecting-and-hardening-vpns)
- [NIST SP 800-77 Rev. 1 — Guide to IPsec VPNs](https://csrc.nist.gov/pubs/sp/800/77/r1/final)
- [NIST SP 800-113 — Guide to SSL VPNs](https://csrc.nist.gov/pubs/sp/800/113/final)
- [CISA — Modern Approaches to Network Access Security](https://www.cisa.gov/resources-tools/resources/modern-approaches-network-access-security)
- [CISA — BOD 23-02: Mitigating the Risk from Internet-Exposed Management Interfaces](https://www.cisa.gov/news-events/directives/binding-operational-directive-23-02)
- [CISA — ED 25-03: Identify and Mitigate Potential Compromise of Cisco Devices](https://www.cisa.gov/news-events/directives/ed-25-03-identify-and-mitigate-potential-compromise-cisco-devices)
- [CISA — Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [strongSwan — swanctl.conf reference](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html)
- [Microsoft Learn — Set-VpnConnectionIPsecConfiguration](https://learn.microsoft.com/en-us/powershell/module/vpnclient/set-vpnconnectionipsecconfiguration)
- [Microsoft Learn — About point-to-site VPN](https://learn.microsoft.com/en-us/azure/vpn-gateway/point-to-site-about)
- [Microsoft Learn — Monitoring data reference for Azure VPN Gateway](https://learn.microsoft.com/en-us/azure/vpn-gateway/monitor-vpn-gateway-reference)
- [Fortinet — FortiOS 7.6 Best Practices: Hardening](https://docs.fortinet.com/document/fortigate/7.6.0/best-practices/555436/hardening)
- [Palo Alto Networks — CVE-2024-3400](https://security.paloaltonetworks.com/CVE-2024-3400)
- [ike-scan — project repository](https://github.com/royhills/ike-scan)
