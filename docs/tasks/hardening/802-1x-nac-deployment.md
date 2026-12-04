---
title: Deploy 802.1X and NAC on Wired and Wireless Networks (RADIUS, EAP-TLS, MAB, Monitor-to-Enforce Rollout)
type: workflow
platforms: [Windows Server, Active Directory, Windows, Linux]
languages: [PowerShell, CMD, Bash]
tasks: [Hardening, Administration, Investigation]
category: Workflow
security_domain: Network
author: RJGProjectz
date_created: 2026-12-04
last_updated: 2026-12-04
tags: [802.1x, nac, network-access-control, radius, nps, freeradius, eap-tls, peap, mab, ad-cs, certificates, dynamic-vlan, guest-vlan, critical-vlan, wpa3-enterprise, pmf, macsec, blast-radius, cisco-ios, lan, wifi, hardening]
aliases: [802.1X deployment, dot1x, NAC deployment, network access control, port-based authentication, RADIUS server, Network Policy Server, NPS, FreeRADIUS, EAP-TLS, MAC Authentication Bypass, MAB, monitor mode, low-impact mode, closed mode, guest VLAN, quarantine VLAN, critical VLAN, dynamic VLAN assignment, WPA2-Enterprise, WPA3-Enterprise, wired autoconfig, NPS event 6273, RADIUS logs, Blast-RADIUS, MACsec]
difficulty: advanced
verified: true
last_verified: 2026-12-04
---

# Deploy 802.1X and NAC on Wired and Wireless Networks (RADIUS, EAP-TLS, MAB, Monitor-to-Enforce Rollout)
> **Created**: 2026-12-04T00:55:00Z
> **Last Modified**: 2026-12-04T01:40:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: VALIDATE BEFORE EXECUTION**
> 802.1X closes ports to anything that does not authenticate. Enforced before every device type has
> a working method, it takes printers, phones, imaging and sometimes the RADIUS servers themselves
> off the network. Roll out in monitor mode first, on one access switch, in a change window with
> console access. Switch configuration is shown in Cisco IOS / IOS XE style as an example; other
> vendors use different keywords. Commands were checked against vendor documentation (Microsoft
> Learn, Cisco IOS XE 17.12 guides, the FreeRADIUS 3.2 default configuration, hostapd and
> NetworkManager references), not run in a lab: confirm syntax for your platform and release. The
> WPA3 mode table in section 9 was checked against the hostapd reference configuration and vendor
> documentation; the Wi-Fi Alliance specification itself is available to members only.

**Trigger:** anyone who plugs into a wall port or knows the Wi-Fi passphrase gets an address on
the internal network; an assessment got in with a copied MAC address; you need to know *which
device and user* is on a port.

**Goal:** a switch port or SSID opens only after the device proves its identity to a RADIUS
server, lands in the VLAN that fits that identity, and every decision is logged.

Background: [MAC addresses and spoofing](../../fundamentals/concepts/mac-address-spoofing.md) ·
[Wi-Fi security](../../fundamentals/concepts/wifi-security.md) ·
[zero trust](../../fundamentals/concepts/zero-trust.md) ·
[authentication, MFA and SSO](../../fundamentals/concepts/authentication-mfa-sso.md).

## Parts and decisions at a glance

| Part | 802.1X name | Examples |
| :--- | :--- | :--- |
| The device asking for access | Supplicant | Windows Wired AutoConfig / WLAN AutoConfig, `wpa_supplicant`, NetworkManager |
| The switch port or access point | Authenticator (RADIUS client, NAS) | Access switch, wireless controller, AP |
| The server that decides | Authentication server | Microsoft NPS, FreeRADIUS, a NAC product (Cisco ISE, Aruba ClearPass, PacketFence) |

The supplicant and the authenticator speak EAP over LAN (EAPOL). The authenticator relays the EAP
conversation to the server inside RADIUS (UDP 1812 authentication, UDP 1813 accounting). The server
answers Access-Accept (optionally with a VLAN or ACL) or Access-Reject.

| Decision | Recommended | Why |
| :--- | :--- | :--- |
| EAP method for managed devices | **EAP-TLS** with machine certificates | No password to phish, spray or relay; works before a user signs in |
| EAP method to retire | PEAP-MSCHAPv2, EAP-MD5, LEAP | Password-based; MSCHAPv2 is crackable offline if a client talks to a fake server; Windows Credential Guard blocks single sign-on with it |
| Devices with no supplicant | MAB into a restricted VLAN (section 6) | A MAC address is not a secret |
| Server certificate check on clients | Always on, with the server name and issuing CA pinned | Without it a rogue AP or switch can collect credentials |
| Number of RADIUS servers | At least two, in different failure domains | The server becomes a single point of failure for the LAN |
| Rollout | Monitor, then low impact, then closed (section 7) | Finds the devices that would break, before they break |

## 1. Inventory what is on the ports today

Every device ends up in one of three groups. Build the list before touching a port.

| Group | Examples | Method |
| :--- | :--- | :--- |
| Managed, has a supplicant | Domain-joined Windows, managed Linux and macOS, managed phones | EAP-TLS |
| Has a supplicant, not managed | Guest and personal devices | Guest VLAN or guest SSID; never the internal VLAN |
| No supplicant | Older printers, cameras, badge readers, building controllers, some IP phones | MAB, restricted VLAN |

Read-only, on a Cisco-style access switch:

```text
show mac address-table dynamic
show interfaces status
show cdp neighbors detail
show lldp neighbors detail
show power inline
```

`show power inline` lists powered devices (phones, cameras, APs); CDP and LLDP name many of them.
Compare the MAC vendor prefixes with your asset inventory and note every port with more than one
MAC address (a phone with a PC behind it, a desk switch, a hypervisor).

Read-only, on a Windows client, to see whether it is ready for certificate authentication:

```powershell
# Wired AutoConfig is the wired supplicant; it is set to Manual and stopped by default
Get-Service -Name dot3svc, WlanSvc -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType

# Machine certificates that can be used for EAP-TLS (Client Authentication EKU, OID 1.3.6.1.5.5.7.3.2)
Get-ChildItem -Path Cert:\LocalMachine\My |
    Where-Object { @($_.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId }) -contains '1.3.6.1.5.5.7.3.2' } |
    Select-Object Subject, NotAfter, Issuer, Thumbprint
```

## 2. Certificates (AD CS)

EAP-TLS needs a certificate on the RADIUS server and on every client, issued by a CA both sides
trust. See [certificate and PKI management](../administration/certificate-and-pki-management.md)
for running the CA itself.

| Certificate | Template to start from | Key points |
| :--- | :--- | :--- |
| RADIUS server (NPS) | **RAS and IAS Server** | Server Authentication EKU; subject or SAN holds the server's DNS name; enrolled by the *RAS and IAS Servers* group |
| Client computer | Duplicate of **Workstation Authentication** | Client Authentication EKU; subject built from Active Directory (DNS name in the SAN); *Domain Computers* get Read, Enroll and Autoenroll |
| Client user (only if you authenticate users) | Duplicate of **User** | Client Authentication EKU; UPN in the SAN |

Turn on autoenrollment in a GPO linked to the computers: **Computer Configuration > Policies >
Windows Settings > Security Settings > Public Key Policies > Certificate Services Client -
Auto-Enrollment** = Enabled, with both renewal and update boxes ticked. See
[Group Policy update](../administration/group-policy-update.md).

```cmd
:: On a client: apply policy, trigger autoenrollment, then list the machine store
gpupdate /target:computer /force
certutil -pulse
certutil -store My
```

- **Machine authentication first.** A computer certificate lets the device authenticate at boot,
  so Group Policy, logon scripts and password changes work before a user signs in.
- **Strong certificate mapping.** Since the February 2025 updates, domain controllers are in Full
  Enforcement for strong certificate-to-account mapping (KB5014754), and NPS maps every client
  certificate to an Active Directory account through a domain controller. Certificates issued by
  an enterprise CA from online templates (subject built from Active Directory) carry the SID
  extension automatically. Offline requests (subject supplied in the request, for example SCEP or
  PKCS through an MDM) need a strong mapping: the SID in a SAN URI
  (`tag:microsoft.com,2022-09-14:sid:<SID>`) or a strong `altSecurityIdentities` mapping set by an
  administrator; otherwise the mapping is refused and NPS rejects the client.
- **The account must exist in Active Directory.** A device that is Microsoft Entra joined only has
  no on-premises computer account or SID, so it cannot use a device certificate against NPS. Use
  user certificates for those devices, or a RADIUS server that does not depend on AD mapping.
- **Revocation.** The RADIUS server must reach the CRL distribution point or OCSP responder of the
  issuing CA. Disabling or deleting the computer account, or revoking the certificate, is how you
  remove a device from the network.
- **Lifetime.** A certificate that expires on a device that is off the network cannot autoenroll
  through a closed port. Keep a remediation path (section 8).

## 3. RADIUS server

### Option A: Microsoft Network Policy Server (NPS)

**CHANGE** - installs a role and registers the server in Active Directory (the role is not
available on a Server Core installation):

```powershell
Install-WindowsFeature -Name NPAS -IncludeManagementTools

# Adds the server to the "RAS and IAS Servers" group so it can read account dial-in properties
netsh nps add registeredserver
```

**CHANGE** - one RADIUS client entry per switch or controller, each with its own long random
shared secret taken from a secret store, not typed into a script:

```powershell
# Requires the Microsoft.PowerShell.SecretManagement module and a registered vault
$plainSecret = Get-Secret -Name 'radius-sw-access-01' -AsPlainText
New-NpsRadiusClient -Name 'SW-ACCESS-01' -Address '10.0.99.11' -SharedSecret $plainSecret -AuthAttributeRequired $true
Remove-Variable -Name plainSecret

# The cmdlet reference requires a service restart after adding a client
Restart-Service -Name IAS
```

`-AuthAttributeRequired $true` makes NPS drop requests from this client that lack the
Message-Authenticator attribute. Set it only for devices that send the attribute (current switch
and controller software does); section 10 lists the audit events that show which do not.

Read-only check. Do not print the `SharedSecret` property: it is returned in clear text.

```powershell
Get-NpsRadiusClient | Select-Object Name, Address, Enabled, AuthAttributeRequired
```

Policies are built in the NPS console (`nps.msc`). The **Configure 802.1X** wizard under
*Standard Configuration > RADIUS server for 802.1X Wireless or Wired Connections* creates a
connection request policy and a network policy; then tighten the network policy:

| Policy part | Setting |
| :--- | :--- |
| Conditions | *NAS Port Type* = Ethernet (wired) or Wireless - IEEE 802.11; *Windows Groups* = the computer group allowed on this VLAN |
| Constraints > Authentication Methods | EAP type **Microsoft: Smart Card or other certificate** (EAP-TLS) only; clear every *Less secure authentication methods* box |
| Settings > Standard RADIUS attributes (dynamic VLAN) | *Tunnel-Type* = Virtual LANs (VLAN); *Tunnel-Medium-Type* = 802 (Includes all 802 media plus Ethernet canonical format); *Tunnel-Pvt-Group-ID* = the VLAN number |
| Order | Most specific policy first: NPS uses the first policy whose conditions match, and a failure against that policy is a reject, not a fall-through |

NPS does not support TEAP, so chaining machine and user authentication in one session needs a
different RADIUS server.

NPS has no cmdlets for building policies. Keep a configuration export for recovery and to copy
the configuration to the second server, and treat the file as a secret:

```powershell
# The export contains every shared secret in clear text: write it to a protected folder only
Export-NpsConfiguration -Path 'D:\Secure\nps-config.xml'
```

Turn on the audit events used in section 10:

```cmd
auditpol /get /subcategory:"Network Policy Server"
auditpol /set /subcategory:"Network Policy Server" /success:enable /failure:enable
```

### Option B: FreeRADIUS 3.x

Paths are `/etc/freeradius/3.0/` with the Debian and Ubuntu distribution packages (service
`freeradius`; `/etc/freeradius/` with the upstream project's own packages) and `/etc/raddb/` on
RHEL-family systems (service `radiusd`).

`clients.conf` - one block per switch or controller:

```text
client sw-access-01 {
    ipaddr = 10.0.99.11
    secret = <unique-shared-secret>
    require_message_authenticator = yes
    shortname = sw-access-01
}
```

With `require_message_authenticator = yes` the server drops any request from this client that
lacks the attribute; `limit_proxy_state` is only evaluated when the setting is `no` or `auto`.

`mods-available/eap` - EAP-TLS only, with the server certificate and the CA that issues client
certificates:

```text
eap {
    default_eap_type = tls

    tls-config tls-common {
        private_key_file = ${certdir}/radius.key
        certificate_file = ${certdir}/radius.pem
        ca_file = ${cadir}/issuing-ca-chain.pem
        tls_min_version = "1.2"
        check_crl = yes
        ca_path = ${cadir}
    }

    tls {
        tls = tls-common
    }
}
```

Remove the `md5`, `gtc`, `peap`, `ttls` and `mschapv2` sub-sections you do not use (and `psk` on
3.2.11 and later), and replace the test certificates that ship in `certs/` before any production
use. As written, any unrevoked certificate from any CA in `ca_file` or `ca_path` is accepted:
point them at the issuing CA for network access only, restrict further with `check_cert_issuer`
or a policy on the `TLS-Client-Cert-*` attributes, and set `check_all_crl = yes` when the chain
has intermediate CAs. With
`check_crl = yes`, `ca_path` must hold the current CRL in hashed form (`c_rehash`), refreshed on a
schedule.

Dynamic VLAN in the `post-auth` section of `sites-available/default`:

```text
post-auth {
    update reply {
        &Tunnel-Type := VLAN
        &Tunnel-Medium-Type := IEEE-802
        &Tunnel-Private-Group-Id := "10"
    }
}
```

Check and test:

```bash
# Syntax check only
sudo freeradius -XC

# Run in the foreground with full debug output (stop the service first); never leave this running
sudo systemctl stop freeradius
sudo freeradius -X
```

`eapol_test` (built from the `wpa_supplicant` source) plays the supplicant and the switch at once,
so you can test EAP-TLS against the server before any switch is configured. Lab only: the shared
secret is visible on the command line.

```bash
cat > eapol-tls.conf <<'EOF'
network={
    key_mgmt=IEEE8021X
    eap=TLS
    identity="host/lab-pc01.example.internal"
    ca_cert="/etc/pki/dot1x/ca.pem"
    client_cert="/etc/pki/dot1x/lab-pc01.pem"
    private_key="/etc/pki/dot1x/lab-pc01.key"
    domain_suffix_match="radius.example.internal"
}
EOF
eapol_test -c eapol-tls.conf -a 10.0.20.11 -p 1812 -s "$RADIUS_TEST_SECRET"
```

The last line of output is `SUCCESS` or `FAILURE`.

### Harden the RADIUS service itself

| Control | Detail |
| :--- | :--- |
| Shared secrets | Unique per device, long and random (22 characters or more; NPS accepts up to 128, some devices fewer), stored in a vault, rotated when an administrator leaves |
| Message-Authenticator (Blast-RADIUS, CVE-2024-3596) | Require the attribute on every client and server. EAP requests always carry it; **for MAB and other PAP/CHAP requests the protocol does not demand it**, so whether it is present depends on the switch or AP software. Confirm with a packet capture, then require it on the server so requests without it are dropped. NPS: install the July 9, 2024 or later cumulative update, tick *Access-Request messages must contain the Message-Authenticator attribute* on each RADIUS client (`Set-NpsRadiusClient -Name 'SW-ACCESS-01' -AuthAttributeRequired $true`), then follow KB5040268: set `netsh nps set limitproxystate all = "audit"` and, where NPS proxies to other RADIUS servers, `netsh nps set requiremsgauth all = "audit"`, review the audit events, then change `audit` to `enable`. FreeRADIUS: `require_message_authenticator = yes` per client (any 3.x); `limit_proxy_state`, the `auto` value and the global `security { }` defaults were added in 3.0.27 / 3.2.5 |
| Transport | RADIUS over UDP protects only a few attributes: user names and MAC addresses cross the network in clear text. Keep it on the management network, or use RADIUS over TLS (RadSec, RFC 6614) or IPsec where both ends support it |
| Reachability | Only switches, controllers and APs may reach UDP 1812/1813; only the RADIUS servers may send change-of-authorization (UDP 3799, or 1700 on some Cisco defaults) to the switches |
| TLS | TLS 1.2 or later for EAP; no export or RC4/3DES suites |
| Server placement | A server VLAN that does not depend on 802.1X itself; the ports of RADIUS servers, domain controllers and the CA are not put in closed mode |

## 4. Switch configuration (wired)

Cisco IOS / IOS XE, classic `authentication` command style. Newer IOS XE releases also offer
policy-based configuration (IBNS 2.0, `policy-map type control subscriber`); the design is the
same. Store keys with type 6 encryption as described in
[management-plane hardening](network-device-management-plane-hardening.md).

**CHANGE** - global:

```text
aaa new-model
!
radius server RADIUS-1
 address ipv4 10.0.20.11 auth-port 1812 acct-port 1813
 key <unique-shared-secret>
radius server RADIUS-2
 address ipv4 10.0.20.12 auth-port 1812 acct-port 1813
 key <unique-shared-secret>
!
aaa group server radius DOT1X-SERVERS
 server name RADIUS-1
 server name RADIUS-2
!
aaa authentication dot1x default group DOT1X-SERVERS
aaa authorization network default group DOT1X-SERVERS
aaa accounting dot1x default start-stop group DOT1X-SERVERS
!
radius-server dead-criteria time 5 tries 3
radius-server deadtime 5
ip radius source-interface Vlan99
!
dot1x system-auth-control
```

`deadtime` is in minutes. Without a probe the switch simply marks a dead server alive again when
the timer ends; add `automate-tester username <probe-user>` under each `radius server` so the
switch tests the server with a dummy request (the reject it gets back is enough to prove the
server answers).

**CHANGE** - access port, in monitor mode (`authentication open`):

```text
interface GigabitEthernet1/0/5
 switchport mode access
 switchport access vlan 10
 authentication port-control auto
 authentication open
 authentication host-mode multi-domain
 authentication order dot1x mab
 authentication priority dot1x mab
 authentication periodic
 authentication timer reauthenticate server
 authentication violation restrict
 mab
 dot1x pae authenticator
 dot1x timeout tx-period 10
 spanning-tree portfast
```

| Line | Meaning |
| :--- | :--- |
| `authentication port-control auto` | The port authenticates; without it the other lines do nothing |
| `authentication open` | Monitor mode: traffic passes before and regardless of the result, but every attempt is logged. Removing this line is what enforces |
| `authentication host-mode` | `single-host` one device; `multi-domain` one data device plus one voice device (the port also needs `switchport voice vlan <id>`, and the RADIUS server must return the Cisco AV-pair `device-traffic-class=voice` for the phone); `multi-auth` every MAC authenticates separately; **`multi-host` authenticates only the first device and lets the rest ride along: avoid it** |
| `authentication order` / `priority` | Try 802.1X first, fall back to MAB; a device that later starts 802.1X replaces its MAB session |
| `dot1x timeout tx-period 10` | With the default of 30 seconds a device with no supplicant waits about 90 seconds for MAB, long enough for DHCP and PXE to time out. Tune with care: too low and slow supplicants land in MAB |
| `authentication periodic` + `timer reauthenticate server` | Re-authenticate at the interval the RADIUS server sends (Session-Timeout) |

`authentication open` is only harmless while nothing else acts on the result: in monitor mode the
RADIUS policy should return a plain Access-Accept (no VLAN, no ACL), and the
`authentication event` lines from section 8 stay off the port until you enforce.

Keep the Layer 2 protections from [switch Layer 2 hardening](switch-layer2-hardening.md) on the
same ports: DHCP snooping, ARP inspection and BPDU guard still matter after authentication.

Verify:

```text
show authentication sessions
show authentication sessions interface GigabitEthernet1/0/5 details
show dot1x all summary
show aaa servers
```

On recent IOS XE the equivalent is `show access-session interface GigabitEthernet1/0/5 details`.
Look for *Status: Authorized*, the method that succeeded (`dot1x` or `mab`), the user or host
name, and the VLAN that was applied.

## 5. Supplicant configuration

### Windows (Group Policy)

| Setting | Where | Value |
| :--- | :--- | :--- |
| Wired AutoConfig service | Computer Configuration > Policies > Windows Settings > Security Settings > System Services | Automatic |
| Wired profile | ... > Security Settings > **Wired Network (IEEE 802.3) Policies** | *Enable use of IEEE 802.1X authentication for network access*; method *Microsoft: Smart Card or other certificate*; authentication mode *Computer authentication* (or *User or computer authentication*) |
| Wireless profile | ... > Security Settings > **Wireless Network (IEEE 802.11) Policies** | SSID, WPA2-Enterprise or WPA3-Enterprise, same EAP settings |
| Server validation (both profiles) | EAP method *Properties* | *Verify the server's identity by validating the certificate* ticked; *Connect to these servers* = the RADIUS server names; only your issuing root CA ticked; *Don't prompt user to authorize new servers or trusted certification authorities* |

Server validation is the setting that defeats a rogue AP or rogue switch presenting its own
certificate. A client that prompts the user, or that validates nothing, will hand over its
identity to anyone.

Read-only checks on a client:

```cmd
netsh lan show interfaces
netsh lan show profiles
netsh wlan show interfaces
netsh wlan show profiles
```

### Linux (NetworkManager)

**CHANGE** - creates a wired profile that authenticates with EAP-TLS:

```bash
sudo nmcli connection add type ethernet con-name wired-dot1x ifname eth0 \
    802-1x.eap tls \
    802-1x.identity "host/lab-pc01.example.internal" \
    802-1x.ca-cert /etc/pki/dot1x/ca.pem \
    802-1x.client-cert /etc/pki/dot1x/lab-pc01.pem \
    802-1x.private-key /etc/pki/dot1x/lab-pc01.key \
    802-1x.private-key-password-flags 4 \
    802-1x.domain-suffix-match radius.example.internal

nmcli -f GENERAL.STATE,802-1x connection show wired-dot1x
```

`private-key-password-flags 4` means the key file has no passphrase: protect it with file
permissions (`root:root`, mode `0600`), or keep the key in a TPM or smart card instead.
`domain-suffix-match` is the server-validation setting. Without NetworkManager, run
`wpa_supplicant` with the `wired` driver (`-D wired`), `ap_scan=0` and, in the network block,
`key_mgmt=IEEE8021X` and `eapol_flags=0`; the certificate keys are the same as in the
`eapol_test` file in section 3.

## 6. Devices that cannot authenticate: MAB and its weakness

With MAC Authentication Bypass the switch waits for 802.1X to time out, then sends the device's
MAC address to RADIUS as both user name and password. The server looks it up in a list.

**The MAC address is the only credential, and it is printed on the device label and visible in
every frame.** Anyone who unplugs a printer and
[copies its MAC](../../fundamentals/concepts/mac-address-spoofing.md) gets whatever the printer
gets. Treat MAB as identification, not authentication.

| Limit the damage | How |
| :--- | :--- |
| Least access per device class | MAB devices get their own VLAN (printers, cameras, building systems) with an ACL or firewall rule set that allows only what the class needs; never the user VLAN |
| Prefer real authentication | Many current printers, phones and APs support EAP-TLS: enrol a certificate and take them off the MAB list |
| Keep the list short and owned | Every MAB entry has an owner, a location and a review date; remove entries when hardware is retired |
| Only where needed | Enable `mab` on ports that serve such devices if your cabling makes that practical |
| Profile | NAC products compare DHCP fingerprint, LLDP/CDP and traffic with the claimed device type; a "printer" that starts scanning the network is flagged |
| Detect | The same MAC on two ports or two switches; a MAB success on a port that used 802.1X yesterday; a MAB device talking to something outside its ACL (section 10) |

On NPS, MAB needs a user account per MAC address (the user name is the MAC; the password is
whatever the switch sends, usually the MAC again) and PAP enabled on the matching network policy,
which breaks any sane password policy. Put those accounts in a dedicated OU and group, deny them interactive and
network logon, match them only in a network policy limited to the MAB VLAN, and consider FreeRADIUS
or a NAC product for the MAB list instead.

## 7. Roll out: monitor, low impact, closed

| Phase | Port behaviour | Exit criteria |
| :--- | :--- | :--- |
| 1. Monitor | `authentication open`, no port ACL: nothing is blocked, everything is logged | For two to four weeks, every port shows a successful 802.1X or an expected MAB; every failure is explained and fixed |
| 2. Low impact | `authentication open` plus a pre-authentication port ACL that allows only DHCP, DNS and the services needed to boot; RADIUS sends a downloadable ACL on success (keep VLAN changes for closed mode: the device already holds an address from the port VLAN) | Help-desk tickets from the pilot floors are near zero; imaging (PXE) and wake-on-LAN work |
| 3. Closed | `authentication open` removed: only EAPOL (plus CDP and spanning tree) passes before authentication; dynamic VLAN assignment fits here | Applied per switch, with a rollback line ready |

- Start with one switch that serves the IT team, then one floor, then the rest.
- Wake-on-LAN needs `authentication control-direction in` on the port so the magic packet can
  leave an unauthorised port.
- In closed mode, plan for the day the RADIUS servers are unreachable (section 8).
- Rollback is one line per port (`authentication open`) or a template you can push; rehearse it.

## 8. Guest, restricted and critical VLANs

| Situation | Cisco-style port command | Use |
| :--- | :--- | :--- |
| No supplicant answers and MAB fails or is not configured | `authentication event no-response action authorize vlan 900` | Guest VLAN: internet only, client isolation |
| A supplicant answers but authentication fails | `authentication event fail action authorize vlan 901` | Restricted (auth-fail) VLAN, for 802.1X failures only (not MAB): remediation only, for example the CA enrolment and patch servers |
| No RADIUS server is reachable | `authentication event server dead action authorize vlan 10` (plus `authentication event server dead action authorize voice` for phones) and `authentication event server alive action reinitialize` | Critical VLAN: decide per site whether an outage should fail open (availability) or fail closed (security) |

A RADIUS server or NAC product can also return a quarantine VLAN or ACL for a device that
authenticates but fails a posture check (no EDR, missing patches), and move it back with a change
of authorization when it is healthy:

```text
aaa server radius dynamic-author
 client 10.0.20.11 server-key <unique-shared-secret>
 client 10.0.20.12 server-key <unique-shared-secret>
```

Every one of these VLANs is reachable by an unauthenticated or failed device, so treat them as
hostile networks: no route to internal subnets, client isolation, and logging at the gateway.

## 9. Wireless: WPA2-Enterprise and WPA3-Enterprise

The access point or controller is the authenticator; the RADIUS and certificate design above is
unchanged.

| Mode | Key management | Management-frame protection (802.11w) | Note |
| :--- | :--- | :--- | :--- |
| WPA2-Enterprise | 802.1X | Optional | Baseline; enable PMF as *capable* at least |
| WPA3-Enterprise transition | 802.1X and 802.1X-SHA256 | Capable | For mixed client fleets |
| WPA3-Enterprise only | 802.1X-SHA256 | **Required** | Stops deauthentication-based attacks on associated clients |
| WPA3-Enterprise 192-bit | Suite B 192-bit | Required | EAP-TLS only, with P-384 elliptic-curve or RSA keys of at least 3072 bits, and GCMP-256 |

- The 6 GHz band (Wi-Fi 6E and later) requires WPA3 (or Enhanced Open for open networks) with
  PMF; WPA2 and the transition modes are not allowed there.
- The supplicant's server-validation setting (section 5) is the defence against
  [evil twin access points](../../fundamentals/concepts/wifi-deauth-rogue-ap.md).
- Keep guest and IoT devices on separate SSIDs mapped to isolated VLANs; a pre-shared key for
  those never reaches the internal network.

`hostapd` example for a Linux-based AP (WPA3-Enterprise only):

```text
ieee8021x=1
wpa=2
wpa_key_mgmt=WPA-EAP-SHA256
rsn_pairwise=CCMP
ieee80211w=2
auth_server_addr=10.0.20.11
auth_server_port=1812
auth_server_shared_secret=<unique-shared-secret>
acct_server_addr=10.0.20.11
acct_server_port=1813
acct_server_shared_secret=<unique-shared-secret>
nas_identifier=ap-floor1-01
```

## 10. Investigate with RADIUS logs

### NPS

With the audit subcategory from section 3 enabled, NPS writes to the Security log:

| Event ID | Meaning |
| :--- | :--- |
| 6272 | Access granted |
| 6273 | Access denied (carries a reason code) |
| 6274 | Request discarded |
| 6278 | Full access granted (the host met the health policy) |

| Reason code (6273) | Meaning | Usual cause |
| :--- | :--- | :--- |
| 16 | Credentials mismatch | Wrong password, or the account does not exist |
| 22 | EAP type cannot be processed by the server | Client offers PEAP, policy allows only EAP-TLS (or the reverse) |
| 23 | Error during EAP processing | Certificate problem on either side; check the CAPI2 log |
| 48 | No matching network policy | Device is not in the group the policy expects; wrong NAS port type |
| 49 | No matching connection request policy | Request from a NAS the policies do not cover |
| 65 | Dial-in permission denied | *Network Access Permission* on the account is set to Deny |
| 66 | Authentication method not enabled on the matching policy | Policy order or method list |
| 265 | Certificate chain issued by an untrusted authority | Client certificate from a CA the server does not trust |

Summarise the last 24 hours of denials by reason and switch (read-only; run on the NPS server in
an elevated session):

```powershell
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$since = (Get-Date).AddHours(-24)
$denied = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 6273; StartTime = $since } -ErrorAction SilentlyContinue)

$rows = foreach ($record in $denied) {
    $eventXml = [xml]$record.ToXml()
    $fields = @{}
    foreach ($node in $eventXml.Event.EventData.Data) { $fields[$node.GetAttribute('Name')] = $node.InnerText }
    [pscustomobject]@{
        TimeCreated    = $record.TimeCreated
        User           = $fields['SubjectUserName']
        CallingStation = $fields['CallingStationID']
        NasAddress     = $fields['NASIPv4Address']
        NasPort        = $fields['NASPort']
        Policy         = $fields['NetworkPolicyName']
        ReasonCode     = $fields['ReasonCode']
    }
}

$rows | Group-Object -Property ReasonCode, NasAddress | Sort-Object -Property Count -Descending |
    Select-Object -First 20 -Property Count, Name
```

NPS accounting and request logs are text files under `%SystemRoot%\System32\LogFiles` by default
(configure them under *Accounting* in the console); forward both those and the Security events to
the SIEM. In the System log, NPS event 13 (a RADIUS message from an address that is not a
configured client) and event 18 (a message with an invalid Message-Authenticator, usually a shared
secret mismatch) show a misconfigured or unexpected device talking to the server.

After the July 2024 updates NPS also logs the Blast-RADIUS checks from section 3: event 4418 (a
request with Proxy-State but no Message-Authenticator was dropped), 4419 and 4420 (the same
conditions were allowed because the setting is in audit mode) and 4421 (logged at service start
while a check is disabled or in audit mode). Events 4419 and 4420 name the switches to fix before
you change `audit` to `enable`.

On the Windows client the supplicant logs are
`Microsoft-Windows-Wired-AutoConfig/Operational` and
`Microsoft-Windows-WLAN-AutoConfig/Operational`:

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Wired-AutoConfig/Operational' -MaxEvents 30 |
    Select-Object TimeCreated, Id, LevelDisplayName, Message | Format-List
```

### FreeRADIUS

In `radiusd.conf`, set `auth = yes` inside the `log { }` section (leave `auth_badpass` and
`auth_goodpass` at `no` so passwords are never logged).

```bash
# Debian/Ubuntu path; RHEL-family uses /var/log/radius/
sudo grep -E 'Login (OK|incorrect)' /var/log/freeradius/radius.log | tail -n 50

# Rejections per switch in the current log
sudo grep 'Login incorrect' /var/log/freeradius/radius.log |
    grep -oE 'from client [^ ]+' | sort | uniq -c | sort -rn | head
```

Accounting records are written per client under `radacct/` in the same log directory.

### What to look for

| Signal | Why it matters |
| :--- | :--- |
| MAB success on a port whose device normally authenticates with 802.1X | Someone replaced the PC with a device using a copied MAC, or the supplicant broke |
| The same Calling-Station-Id (MAC) on two ports or switches within minutes | MAC cloning, unless the device is a known roamer |
| A burst of rejects from one port with changing identities | Credential guessing at the wall socket |
| Rejects with an untrusted-chain or wrong-EAP-type reason on the wireless SSID | A device configured for another network, or a probing attacker |
| Requests from a NAS address that is not in the client list | A rogue or misconfigured switch or AP |
| Devices sitting in the guest or restricted VLAN for days | Broken enrolment: fix before closed mode |
| A user-port MAC with an AP or switch vendor prefix | Unauthorised AP or desk switch |

Related detections and investigations:
[WLAN events (Sigma)](../../detection/sigma/wlan-events.md) ·
[unmanaged device access (Sigma)](../../detection/sigma/unmanaged-mobile-access.md) ·
[failed authentication investigation](../investigation/failed-authentication.md) ·
[certificate handshake failure](../troubleshooting/certificate-handshake-failure.md).

## 11. What 802.1X does not stop

- **Riding an authenticated session.** 802.1X authenticates at connection time; afterwards the
  switch forwards any frame with the authorised MAC address. A device placed in line between an
  authenticated PC and the wall port can reuse that PC's MAC and IP address. Mitigations: MACsec
  (IEEE 802.1AE with MKA) with a must-secure policy encrypts and authenticates every frame
  between the client and the switch (the Cisco default, should-secure, still accepts unencrypted
  frames); physical control of cabling; detection of duplicate MAC and TTL or fingerprint
  changes. `single-host` or `multi-domain` host mode stops an added device that uses its own MAC,
  not one that reuses the PC's.
- **MAB devices** (section 6).
- **A compromised but valid device.** Authentication says which device it is, not that it is
  healthy. Posture checks, EDR and [segmentation](../../fundamentals/networking/microsegmentation.md)
  cover that.
- **Traffic after admission.** VLAN and ACL design decide what an admitted device can reach.

## Verification checklist

- [ ] A domain-joined test PC authenticates with EAP-TLS at the sign-in screen (no user logged on)
      and `show authentication sessions` shows method `dot1x`, status authorised, expected VLAN.
- [ ] An unmanaged laptop on the same port gets the guest or restricted VLAN, or nothing, and
      cannot reach an internal address.
- [ ] A laptop with a printer's MAC address lands in the printer VLAN and cannot reach anything
      outside the printer ACL.
- [ ] A test client configured to trust any server certificate is not part of the build: the GPO
      profile shows server validation with named servers and a pinned CA.
- [ ] Revoking a test computer certificate (and publishing the CRL) or disabling its account
      causes a reject at the next re-authentication.
- [ ] With both RADIUS servers unreachable, ports behave as designed (critical VLAN or closed).
- [ ] Every RADIUS client entry requires Message-Authenticator and has its own shared secret.
- [ ] NPS events 6272/6273 or FreeRADIUS `Login` lines, and switch authentication messages, arrive
      in the SIEM.
- [ ] The MAB list has an owner and a review date for every entry.
- [ ] On the enterprise SSID, a WPA3-capable client connects with PMF required, and a test AP with
      the same SSID and a different certificate is refused by the client.

ATT&CK relevance: these controls limit **T1200** (hardware additions: rogue devices on a wall
port), **T1557** (adversary-in-the-middle through a rogue access point or switch), **T1040**
(network sniffing from an unauthorised port) and **T1078** (valid accounts: password-based Wi-Fi
credentials replaced by certificates).

## Related

- [Switch Layer 2 hardening](switch-layer2-hardening.md)
- [Network device management-plane hardening](network-device-management-plane-hardening.md)
- [VPN gateway hardening](vpn-gateway-hardening.md)
- [Certificate and PKI management](../administration/certificate-and-pki-management.md)
- [MAC addresses and spoofing](../../fundamentals/concepts/mac-address-spoofing.md)
- [Wi-Fi security](../../fundamentals/concepts/wifi-security.md)
- [Deauthentication and rogue APs](../../fundamentals/concepts/wifi-deauth-rogue-ap.md)
- [Microsegmentation](../../fundamentals/networking/microsegmentation.md)
- [Wi-Fi / wireless assessment (offensive view)](../../offensive/wifi-wireless-assessment.md)

## Sources

- [IEEE 802.1X-2020 — Port-Based Network Access Control](https://standards.ieee.org/ieee/802.1X/7345/)
- [RFC 2865 — Remote Authentication Dial In User Service (RADIUS)](https://www.rfc-editor.org/rfc/rfc2865)
- [RFC 3580 — IEEE 802.1X Remote Authentication Dial In User Service (RADIUS) Usage Guidelines](https://www.rfc-editor.org/rfc/rfc3580)
- [RFC 5216 — The EAP-TLS Authentication Protocol](https://www.rfc-editor.org/rfc/rfc5216)
- [RFC 6614 — Transport Layer Security (TLS) Encryption for RADIUS](https://www.rfc-editor.org/rfc/rfc6614)
- [Microsoft Learn — Network Policy Server (NPS)](https://learn.microsoft.com/en-us/windows-server/networking/technologies/nps/nps-top)
- [Microsoft Learn — Configure certificate templates for PEAP and EAP requirements](https://learn.microsoft.com/en-us/windows-server/networking/technologies/nps/nps-manage-cert-requirements)
- [Microsoft Learn — NPS PowerShell module](https://learn.microsoft.com/en-us/powershell/module/nps/)
- [Microsoft Support — KB5014754: Certificate-based authentication changes on Windows domain controllers](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16)
- [Microsoft Support — KB5040268: How to manage the Access-Request packets attack vulnerability associated with CVE-2024-3596](https://support.microsoft.com/en-us/topic/kb5040268-how-to-manage-the-access-request-packets-attack-vulnerability-associated-with-cve-2024-3596-a0e2f0b1-f200-4a7b-844f-48d1d5ab9e66)
- [Cisco — Security Configuration Guide, Cisco IOS XE Dublin 17.12.x (Catalyst 9300 Switches)](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sec/b_1712_sec_9300_cg.html)
- [FreeRADIUS — Documentation](https://www.freeradius.org/documentation/)
- [Blast-RADIUS (CVE-2024-3596)](https://www.blastradius.fail/)
- [hostapd and wpa_supplicant](https://w1.fi/)
- [NetworkManager — nm-settings: 802-1x](https://networkmanager.dev/docs/api/latest/settings-802-1x.html)
- [Wi-Fi Alliance — Security](https://www.wi-fi.org/security)
- [Cisco — MAC Authentication Bypass Deployment Guide](https://www.cisco.com/c/en/us/td/docs/solutions/Enterprise/Security/TrustSec_1-99/MAB/MAB_Dep_Guide.html)
- [Cisco — RADIUS Change of Authorization](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_usr_aaa/configuration/xe-16/sec-usr-aaa-xe-16-book/sec-rad-coa.html)
- [FreeRADIUS — Security advisories (Blast-RADIUS settings)](https://www.freeradius.org/security/)
- [Microsoft Learn — Credential Guard considerations and known issues](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/considerations-known-issues)
- [Microsoft Learn — EAP for network access (EAP-TLS, PEAP and TEAP settings)](https://learn.microsoft.com/en-us/windows-server/networking/technologies/extensible-authentication-protocol/network-access)
- [NSA — Network Infrastructure Security Guide](https://media.defense.gov/2022/Jun/15/2003018261/-1/-1/0/CTR_NSA_NETWORK_INFRASTRUCTURE_SECURITY_GUIDE_20220615.PDF)
