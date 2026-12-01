---
title: Harden the Management Plane of Network Devices (AAA, SSH, SNMPv3, NTP, Logging, Config Backup)
type: workflow
platforms: [Linux]
languages: [Bash]
tasks: [Hardening, Assurance, Administration]
category: Workflow
security_domain: Network
author: RJGProjectz
date_created: 2026-11-30
last_updated: 2026-12-01
tags: [network-device, management-plane, hardening, aaa, tacacs, radius, ssh, snmpv3, ntp, syslog, config-backup, firmware, cisco-ios, fortigate, pfsense, opnsense, known-exploited-vulnerabilities]
aliases: [network device hardening, router hardening, switch management hardening, management plane hardening, TACACS+, AAA new-model, disable telnet, SSH version 2, SNMPv3, remove SNMP community, NTP authentication, management VRF, vty access-class, config backup, Oxidized, RANCID, login banner, firmware lifecycle]
difficulty: advanced
verified: true
last_verified: 2026-12-01
---

# Harden the Management Plane of Network Devices (AAA, SSH, SNMPv3, NTP, Logging, Config Backup)
> **Created**: 2026-11-30T20:00:00Z
> **Last Modified**: 2026-12-01T18:00:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: VALIDATE BEFORE EXECUTION**
> AAA, VTY access lists and SSH settings are the classic way to lock yourself out of a router or
> switch. Keep a console session open, confirm the local fallback account works **before** you
> point the device at a AAA server, and save the configuration only after you have logged in again
> through a second session. Snippets are examples with placeholder secrets. Commands were checked
> against vendor documentation, not run in a lab: confirm syntax for your software release.

**Trigger:** you deploy or inherit routers, switches or firewalls; an audit finds Telnet, SNMP
`public` or shared admin passwords; or an advisory describes attackers living on network devices.

**Goal:** every administrative action on a network device is made by a named person over an
encrypted channel from a management network, is authorised and logged centrally, and the running
configuration and firmware are known to match what you approved.

The **management plane** is how you operate the device (SSH, web UI, SNMP, API, syslog, NTP). The
control plane (routing protocols, spanning tree) and data plane (forwarded traffic) have their own
pages: [switch Layer 2 hardening](switch-layer2-hardening.md) and
[perimeter firewall hardening](perimeter-firewall-hardening.md).

| # | Control | Stops |
| :--- | :--- | :--- |
| 1 | Central AAA (TACACS+ or RADIUS) with per-user accounts, one local fallback | Shared passwords; no record of who did what |
| 2 | SSH v2 only; Telnet and plain HTTP off | Credential capture on the wire |
| 3 | Management on a dedicated network, with ACLs on every management service | Reaching the login prompt from user or internet networks |
| 4 | SNMPv3 with authentication and privacy; no v1/v2c communities | Configuration and topology disclosure; SNMP write abuse |
| 5 | Authenticated NTP | Wrong timestamps in logs; certificate validation failures |
| 6 | Syslog and command accounting to the SIEM | Undetected logins and changes |
| 7 | Scheduled configuration backup with diff | Unapproved changes; slow recovery |
| 8 | Firmware lifecycle and image verification | Known-exploited vulnerabilities; tampered images |
| 9 | Login banner, session timeouts, unused services off | Legal ambiguity; idle sessions; extra attack surface |

## 1. Audit from the management station

Read-only checks from a Linux host. Use devices you administer.

```bash
DEV="10.0.99.11"
# Which management services answer? (23 Telnet, 80 HTTP, 161 SNMP, 69 TFTP should not)
nmap -Pn -sT -p 22,23,80,443,830 "$DEV"
sudo nmap -Pn -sU -p 69,123,161 "$DEV"

# SSH protocol and algorithms offered
nmap -Pn -p 22 --script ssh2-enum-algos "$DEV"

# Default SNMP communities must NOT answer (a timeout is the pass result)
snmpget -v2c -c public  -t 2 -r 0 "$DEV" 1.3.6.1.2.1.1.1.0
snmpget -v2c -c private -t 2 -r 0 "$DEV" 1.3.6.1.2.1.1.1.0
```

Run the same scan from a **user** VLAN. The pass result there is that nothing answers at all.

## 2. AAA: named accounts, central authentication, command accounting

- **TACACS+** separates authentication, authorisation and accounting and can authorise and log
  each command: the usual choice for device administration. **RADIUS** works where TACACS+ is not
  available. Put MFA on the AAA server or the jump host in front of it.
- One **local fallback account** per device, used only when the AAA servers are unreachable. Long
  random password, stored in the password vault, different per device where practical, rotated
  after use.
- Map directory groups to roles: read-only for monitoring staff, full for few.

Cisco IOS / IOS XE:

```text
enable algorithm-type scrypt secret <enable-secret>
username breakglass privilege 15 algorithm-type scrypt secret <long-random-secret>
service password-encryption
!
aaa new-model
tacacs server TAC1
 address ipv4 10.0.99.10
 key <tacacs-key>
aaa group server tacacs+ TAC-GRP
 server name TAC1
!
aaa authentication login default group TAC-GRP local
aaa authorization exec default group TAC-GRP local
aaa accounting exec default start-stop group TAC-GRP
aaa accounting commands 15 default start-stop group TAC-GRP
!
login block-for 120 attempts 5 within 60
login on-failure log
login on-success log
```

`local` after the server group is the fallback: it is used only when no AAA server responds, not
when the server rejects the login. `service password-encryption` (type 7) is reversible; it only
hides passwords from a glance. Use `algorithm-type scrypt` (type 9) for local secrets.

Verify: `show tacacs` (TACACS+ servers), `show aaa servers` (RADIUS servers only), `show users`,
`show running-config | include ^username|^enable`.

FortiGate: remote administrators through a TACACS+ (or RADIUS/SAML) server group, plus lockout
and timeout.

```text
config user tacacs+
    edit "TAC1"
        set server "10.0.99.10"
        set key <tacacs-key>
        set authorization enable
    next
end
config system global
    set admintimeout 10
    set admin-lockout-threshold 3
    set admin-lockout-duration 300
    set strong-crypto enable
end
```

pfSense and OPNsense: add a RADIUS or LDAP server under **System > User Manager > Authentication
Servers** (pfSense) or **System > Access > Servers** (OPNsense, which also has a built-in TOTP
second factor), then select it as the authentication source for the web UI. Keep the local admin
as the documented fallback.

## 3. Encrypted management only

Cisco IOS / IOS XE:

```text
ip domain name example.com
crypto key generate rsa modulus 3072
ip ssh version 2
ip ssh time-out 60
ip ssh authentication-retries 3
!
no ip http server
no ip http secure-server
!
line vty 0 15
 transport input ssh
 exec-timeout 10 0
line con 0
 exec-timeout 10 0
```

- `transport input ssh` removes Telnet from the VTY lines. `ip ssh version 2` refuses SSHv1.
- If you need the web UI or RESTCONF, keep `ip http secure-server` but bind it to the management
  ACL (`ip http access-class ipv4 MGMT-ONLY`) and turn off `ip http server` (plain HTTP). The IOS XE web UI has
  had critical flaws exploited in the wild (CVE-2023-20198): off is the safe default.
- Remove weak SSH algorithms if the release allows (`ip ssh server algorithm encryption`,
  `ip ssh server algorithm mac`, `ip ssh server algorithm kex`), then re-run the
  `ssh2-enum-algos` check.

FortiGate: `set admin-https-ssl-versions tlsv1-2 tlsv1-3` under `config system global`; no `http`
or `telnet` in any interface's `allowaccess`. pfSense: **System > Advanced**, **Admin Access**
tab: protocol *HTTPS (SSL/TLS)* and *SSHd Key Only* set to *Public Key Only*. OPNsense:
**System > Settings > Administration**: web GUI protocol *HTTPS*, and *Permit password login*
cleared under Secure Shell.

Verify: `show ip ssh`, `show running-config | section line vty`.

## 4. Management network and access lists

1. Management interfaces sit in a dedicated VLAN or VRF, or on the out-of-band port. User VLANs
   have no route to it.
2. Administrators reach it only from a jump host or privileged access workstation.
3. Every management service on the device is also restricted by an ACL, so a routing mistake does
   not expose the login prompt.

```text
ip access-list standard MGMT-ONLY
 permit 10.0.99.0 0.0.0.255
 deny   any log
!
line vty 0 15
 access-class MGMT-ONLY in
```

Add `vrf-also` to the `access-class` line when sessions arrive through a management VRF. On
FortiGate set `trusthost1` to `trusthost10` (and `ip6-trusthost1` to `ip6-trusthost10`) on each
account under `config system admin`, and remove administrative `allowaccess` from
non-management interfaces (see
[SD-WAN hardening, section 2](sd-wan-hardening.md#2-lock-down-the-management-plane)). On pfSense /
OPNsense write an explicit rule allowing the management subnet to the web UI and SSH ports, then
block those ports from every other interface.

## 5. SNMPv3 only

SNMP v1 and v2c send the community string in clear text, and a read-write community can change
the configuration. Remove every community and use v3 at the `authPriv` level.

```text
no snmp-server community public
no snmp-server community private
!
snmp-server group NMS-RO v3 priv access MGMT-ONLY
snmp-server user nms NMS-RO v3 auth sha <auth-passphrase> priv aes 128 <priv-passphrase>
```

The `snmp-server user` line does not appear in the running configuration; check it with
`show snmp user`. Test from the monitoring host:

```bash
# Must work (authPriv)
snmpget -v3 -l authPriv -u nms -a SHA -A '<auth-passphrase>' -x AES -X '<priv-passphrase>' "$DEV" 1.3.6.1.2.1.1.5.0
```

AES-128 is the standard SNMPv3 privacy algorithm (RFC 3826). AES-192 and AES-256 are vendor
extensions: Cisco's `priv aes 256` needs a monitoring tool that implements Cisco's variant (in
net-snmp, `-x AES-256-C`, present only in builds configured with `--enable-blumenthal-aes` and
not listed in the `snmpcmd` man page), so test before you standardise on it. Use a
stronger authentication hash (`auth sha-2 256` or higher, IOS XE 17.10 and later, with AES
privacy) where both ends support it. From IOS XE 17.11 the device rejects MD5, DES and 3DES for
SNMPv3 users by default.

FortiGate: `config system snmp user` with `set security-level auth-priv`, and no entries under
`config system snmp community`. pfSense: use the NET-SNMP package, which includes SNMPv3, rather
than the built-in SNMP service, or leave SNMP off.

## 6. Authenticated time

Log correlation, certificate validation and Kerberos-based AAA all depend on the clock.

```text
ntp authenticate
ntp authentication-key 1 hmac-sha2-256 <ntp-key>
ntp trusted-key 1
ntp server 10.0.99.20 key 1
ntp server 10.0.99.21 key 1
!
clock timezone UTC 0 0
service timestamps log datetime msec show-timezone
service timestamps debug datetime msec show-timezone
```

Use two or more internal time sources, keep devices on UTC, and restrict who may query or
synchronise with the device (`ntp access-group`). Older releases offer only MD5 keys: still
better than unauthenticated time. Verify with `show ntp status` and `show ntp associations detail`
(look for `authenticated`).

## 7. Logging and accounting

```text
logging host 10.0.99.30
logging trap informational
logging source-interface Loopback0
logging buffered 64000 informational
!
archive
 log config
  logging enable
  notify syslog contenttype plaintext
  hidekeys
```

The `archive log config` block sends every configuration command, with the username, to syslog;
`hidekeys` keeps passwords out of those messages. With TACACS+ accounting from section 2 you get
the same record on the AAA server.

Send to the SIEM and alert on:

| Event | Why |
| :--- | :--- |
| Login with the local fallback account | Should happen only during an AAA outage |
| Login from an address outside the management network | ACL gap or stolen credentials |
| Configuration change outside a change window | Unapproved change or intruder |
| New local user, SNMP community, or AAA server | Persistence |
| ACL or logging configuration removed | Defence evasion |
| Reload, image change, or boot variable change | Possible firmware tampering |
| Many failed logins | Guessing |

FortiGate: `config log syslogd setting` with `set mode reliable` and `set enc-algorithm high`
sends logs over TLS. pfSense: **Status > System Logs**, **Settings** tab, *Send log messages to
remote syslog server*. OPNsense: **System > Settings > Logging**, **Remote** tab.

→ [Centralised log forwarding](../administration/centralized-log-forwarding-wef-rsyslog.md) ·
[SIEM concepts](../../fundamentals/concepts/siem.md)

## 8. Back up configurations and diff them

A nightly pull into version control gives you recovery **and** change detection. Purpose-built
tools (Oxidized, RANCID) handle many vendors and strip lines that change on every pull; the
principle is this:

```bash
#!/usr/bin/env bash
# Pull running configs over SSH into a git repository and report what changed. Read-only on devices.
set -euo pipefail

REPO="/var/lib/netcfg"            # git repository; restrict access - configs hold hashes and keys
HOSTS="${REPO}/hosts.txt"         # one device name or address per line

cd "$REPO"
mkdir -p configs
while read -r host; do
    [[ -z "$host" || "$host" == \#* ]] && continue
    # Key-based login as a read-only backup account; host keys must already be in known_hosts
    ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "backup@${host}" 'show running-config' \
        < /dev/null > "configs/${host}.cfg"
done < "$HOSTS"

git add configs
if ! git diff --cached --quiet; then
    git commit -q -m "config snapshot $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    git show --stat --oneline HEAD >&2     # send this to the ticket queue or SIEM
fi
```

- Give the backup account only the commands it needs (TACACS+ command authorisation, or a
  restricted privilege level / admin profile).
- Treat the repository as sensitive: encrypt it at rest and limit who can read it.
- Compare on the device as well: `show archive config differences nvram:startup-config
  system:running-config` (Cisco) shows unsaved changes.
- FortiGate: `execute backup config sftp ...` or FortiManager revision history. pfSense: **Diagnostics > Backup &
  Restore** (configuration history is kept on the box). OPNsense: **System > Configuration >
  Backups / History**.

## 9. Firmware lifecycle and image integrity

- Keep an inventory of model, software version and end-of-support date for every device. Replace
  or isolate anything past end of support.
- Subscribe to vendor security advisories and the CISA Known Exploited Vulnerabilities catalogue.
  Internet-facing devices get the emergency patch timeline in
  [VPN gateway hardening, section 9](vpn-gateway-hardening.md#9-patch-the-gateway-as-an-emergency).
- Download images only from the vendor, and compare the hash with the published value before
  installing (`verify /sha512` needs IOS XE 16.5.1 or later; older software has `/md5` only):

```text
verify /sha512 flash:<image-file>                (Cisco: compare with the SHA-512 on the download page)
show version                                     (Cisco: running image and uptime)
get system status                                (FortiGate: version and build)
```

- An unexpected reload, a changed boot variable or an image file you did not copy is a reason to
  investigate, not just to reboot.

See [vulnerability management](../../fundamentals/concepts/vulnerability-management.md).

## 10. Banner, timeouts and unused services

```text
banner login ^
Authorised users only. Activity is logged and monitored.
^
!
no ip source-route
no service pad
no ip bootp server
no service tcp-small-servers
no service udp-small-servers
no service config
```

- On IOS XE 16.6.4 and later the TCP and UDP small servers are already off by default, and BOOTP
  is disabled with `ip dhcp bootp ignore` (which leaves DHCP running) rather than
  `no ip bootp server`. Keep the older lines for earlier software.
- The banner states that access is restricted and monitored. Do not put the organization name,
  device role or software version in it. Have legal counsel approve the wording.
- Idle timeout of 10 minutes or less on console, VTY and web sessions.
- Disable discovery protocols (CDP, LLDP) on interfaces facing networks you do not control.
- Disable Cisco Smart Install (`no vstack`) where present; it has been abused to steal and
  replace configurations.

## Hardening guide mapping

| Control here | CIS Cisco IOS XE Benchmark | NSA Network Infrastructure Security Guide |
| :--- | :--- | :--- |
| AAA, local accounts, passwords | 1 Management Plane: AAA, access and password rules | 4 Authentication, authorization, and accounting; 5 Local administrator accounts and passwords |
| VTY transport, access class, timeouts | 1 Management Plane: access rules | 7 Remote administration and network services |
| Banner | 1 Management Plane: banner rules | 10 Notification and consent banners |
| SNMP | 1 Management Plane: SNMP rules | 7 Remote administration and network services |
| SSH settings (domain name, key size, version, retries, timeout) | 2 Control Plane: global service rules | 7 Remote administration and network services |
| Logging and NTP | 2 Control Plane: logging and NTP rules | 6 Remote logging and monitoring |
| Unused services | 2 Control Plane: global service rules | 7.9 Disable unnecessary network services |
| Configuration and image integrity, firmware lifecycle | Not a dedicated section | 3 Security maintenance |

Section names are from the CIS Cisco IOS XE 17.x benchmark and the NSA guide; check the numbering
in the version you download. CIS also publishes benchmarks for FortiGate and Palo Alto firewalls;
map the same nine controls.

## Verification checklist

- [ ] From a user VLAN, no management port on any network device answers.
- [ ] From the management network, only SSH (and HTTPS where needed) answers; Telnet, HTTP and
      TFTP do not.
- [ ] `snmpget` with community `public` and `private` times out; the SNMPv3 `authPriv` query works.
- [ ] A named administrator can log in with AAA; with the AAA servers blocked, the fallback account
      works and its use raises an alert.
- [ ] A test configuration change appears in the SIEM with the administrator's name, and in the
      next backup diff.
- [ ] `show ntp associations detail` (or the product's equivalent) shows an authenticated peer,
      and the device clock is within one second of the SIEM's.
- [ ] Every device runs a supported release with no open KEV-listed CVE.

ATT&CK relevance: these controls limit **T1078** (valid accounts) and **T1110** (brute force)
against device logins, **T1602** (data from configuration repository, including SNMP and
configuration dumps), **T1601** (modify system image) and **T1685** (disable or modify tools,
such as removing logging or ACLs).

## Related

- [Switch Layer 2 hardening](switch-layer2-hardening.md)
- [Perimeter firewall hardening](perimeter-firewall-hardening.md)
- [SD-WAN hardening](sd-wan-hardening.md)
- [VPN gateway hardening](vpn-gateway-hardening.md)
- [Centralised log forwarding](../administration/centralized-log-forwarding-wef-rsyslog.md)
- [SSH key deployment](../administration/ssh-key-deployment.md)
- [Authentication, MFA and SSO](../../fundamentals/concepts/authentication-mfa-sso.md)

## Sources

- [NSA — Network Infrastructure Security Guide](https://media.defense.gov/2022/Jun/15/2003018261/-1/-1/0/CTR_NSA_NETWORK_INFRASTRUCTURE_SECURITY_GUIDE_20220615.PDF)
- [CISA — Enhanced Visibility and Hardening Guidance for Communications Infrastructure](https://www.cisa.gov/resources-tools/resources/enhanced-visibility-and-hardening-guidance-communications-infrastructure)
- [CISA — BOD 23-02: Mitigating the Risk from Internet-Exposed Management Interfaces](https://www.cisa.gov/news-events/directives/binding-operational-directive-23-02)
- [Cisco — IOS XE Software Hardening Guide](https://sec.cloudapps.cisco.com/security/center/resources/IOS_XE_hardening)
- [Cisco — Harden IOS Devices](https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html)
- [Cisco — Catalyst 9300 System Management Configuration Guide: Administering the Device (NTP authentication)](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sys_mgmt/b_1712_sys_mgmt_9300_cg/administering_the_device.html)
- [Cisco — Catalyst 9300 Security Configuration Guide: Configuring TACACS+](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sec/b_1712_sec_9300_cg/configuring_tacacs_.html)
- [Cisco — SNMP Configuration Guide, IOS XE 17.x: SNMP support](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/configuration/xe-17-x/snmp-xe-17-book/nm-snmp-cfg-snmp-support.html)
- [Cisco — IOS XE Software Integrity Assurance](https://sec.cloudapps.cisco.com/security/center/resources/ios_xe_integrity_assurance.html)
- [Cisco Security Advisory — IOS XE Web UI (CVE-2023-20198)](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z)
- [CIS — Cisco Benchmarks](https://www.cisecurity.org/benchmark/cisco)
- [Fortinet — FortiOS 7.6 Best Practices: Hardening](https://docs.fortinet.com/document/fortigate/7.6.0/best-practices/555436/hardening)
- [Fortinet — FortiOS 7.6 CLI Reference: config system global](https://docs.fortinet.com/document/fortigate/7.6.0/cli-reference/339914554/config-system-global)
- [Netgate — pfSense: Authentication servers](https://docs.netgate.com/pfsense/en/latest/usermanager/authentication-servers.html)
- [Netgate — pfSense: Admin Access tab](https://docs.netgate.com/pfsense/en/latest/config/advanced-admin.html)
- [OPNsense — Two-factor authentication](https://docs.opnsense.org/manual/two_factor.html)
- [OPNsense — System settings (Administration, Logging)](https://docs.opnsense.org/manual/settingsmenu.html)
- [net-snmp — snmpcmd(1) common options](https://manpages.debian.org/unstable/snmp/snmpcmd.1.en.html)
- [Oxidized — project repository](https://github.com/ytti/oxidized)
- [RFC 8907 — The TACACS+ Protocol](https://www.rfc-editor.org/rfc/rfc8907)
- [RFC 3414 — User-based Security Model for SNMPv3](https://www.rfc-editor.org/rfc/rfc3414)
- [RFC 3826 — AES Cipher Algorithm in the SNMP User-based Security Model](https://www.rfc-editor.org/rfc/rfc3826)
- [CISA — Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
