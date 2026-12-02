---
title: Build and Monitor an External Attack Surface Inventory (Defender View)
type: workflow
platforms: [Linux, Azure, AWS, GCP]
languages: [Bash]
tasks: [Assurance, Hardening]
category: Workflow
security_domain: Network
author: RJGProjectz
date_created: 2026-12-01
last_updated: 2026-12-01
tags: [attack-surface, easm, inventory, certificate-transparency, dns, dangling-dns, subdomain-takeover, cloud-public-ip, exposed-admin-panel, tls, security-headers, security-txt, exposure-monitoring]
aliases: [external attack surface management, EASM, internet exposure inventory, own-asset discovery, certificate transparency search, crt.sh, DNS zone review, dangling DNS, subdomain takeover check, dangling CNAME, public IP export, exposed admin panel, default page, TLS regression scan, security.txt, RFC 9116, shadow IT discovery]
difficulty: intermediate
verified: true
last_verified: 2026-12-01
---

# Build and Monitor an External Attack Surface Inventory (Defender View)
> **Created**: 2026-12-01T15:00:00Z
> **Last Modified**: 2026-12-01T15:00:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: VALIDATE BEFORE EXECUTION**
> Run these checks only against domains, addresses and cloud accounts your organization owns or
> has written permission to test. Everything here is read-only: lookups in public data, exports
> from your own accounts, zone transfer attempts against your own name servers, and a few HTTP or
> TLS requests per host. The `ssl-enum-ciphers` scan in step 7 opens many TLS connections and
> Nmap classes it as intrusive. A name that resolves to someone else's
> infrastructure (a SaaS provider, a CDN) is in your inventory but **not** in your scan scope:
> follow that provider's testing policy. Commands were checked against vendor documentation, not
> run in a lab.

**Trigger:** you cannot answer "what do we expose to the internet, and who owns each item?"; a
penetration test or bug-bounty report names a host nobody recognises; a cloud migration or
company acquisition; a quarterly review.

**Goal:** one inventory of every internet-facing name, address and service, each with an owner,
rebuilt on a schedule from authoritative sources, with an alert when something new appears or a
record points at a resource you no longer control.

Attackers build the same list with the methods in the
[offensive reconnaissance workflow](../../offensive/osint-active-recon.md). This page is the
defender's version: you have better sources than they do (your registrar, your DNS zones, your
cloud accounts), so start from those and use public data to find what the official sources miss.

| # | Step | Finds |
| :--- | :--- | :--- |
| 1 | Seed list from authoritative sources | The domains, ranges and cloud accounts you are responsible for |
| 2 | Certificate transparency search | Hostnames nobody recorded, including test and vendor-hosted sites |
| 3 | DNS zone export and review | Every published name, stale records, open zone transfer |
| 4 | Cloud public endpoint export | Public IPs and internet-facing load balancers in every account |
| 5 | Dangling DNS check | Records that point at released resources (subdomain takeover) |
| 6 | Web triage | Admin panels, default pages, forgotten applications |
| 7 | TLS and header regression check | Expiring certificates, weak protocols, missing headers |
| 8 | `security.txt` | Whether a finder can report a problem to you |
| 9 | Scheduled diff and alert | New or changed exposure between runs |

## 1. Seed list

Write down the starting points and where each comes from. Keep the files in a private git
repository: the inventory is sensitive.

| Seed | Authoritative source |
| :--- | :--- |
| Registered domains | Registrar account export; finance records for renewals; legal for brands and acquired companies |
| IP ranges and AS numbers | Regional Internet Registry account (ARIN, RIPE NCC, APNIC), ISP contracts |
| Cloud accounts | Azure tenant and management groups, AWS Organizations, GCP organization |
| DNS zones | Every DNS provider in use, including registrar-hosted zones |
| SaaS with your name on it | Procurement and SSO application list (status pages, help centres, marketing sites) |

```text
/srv/easm/
  seeds/domains.txt        one registered domain per line
  seeds/ranges.txt         CIDR ranges you own (the scope file for the outside-in port scan)
  runs/YYYY-MM-DD/         output of each run
```

## 2. Certificate transparency

Browsers such as Chrome accept a publicly trusted TLS certificate only if it has been recorded
in public Certificate Transparency (CT) logs, so public certificate authorities log practically
every TLS certificate they issue. Searching the logs for your domains lists hostnames that have had a certificate, including ones created outside the
normal process.

```bash
#!/usr/bin/env bash
# Hostnames seen in certificate transparency logs for each seed domain. Public data, read-only.
set -euo pipefail

SEEDS="/srv/easm/seeds/domains.txt"
RUN="/srv/easm/runs/$(date -u +%Y-%m-%d)"
mkdir -p "$RUN"

while read -r domain || [[ -n "$domain" ]]; do
    [[ -z "$domain" || "$domain" == \#* ]] && continue
    # %25 is a URL-encoded % wildcard: every name under the domain
    if ! curl -sf --retry 3 --max-time 60 "https://crt.sh/?q=%25.${domain}&output=json" |
            jq -r '.[].name_value' | tr 'A-Z' 'a-z' | sed 's/^\*\.//'; then
        echo "WARN: crt.sh query failed for ${domain}" >&2     # an error page is not JSON
    fi
    sleep 5      # crt.sh is a free shared service: query slowly
done < "$SEEDS" | LC_ALL=C sort -u > "${RUN}/ct-names.txt"

wc -l "${RUN}/ct-names.txt"
```

- A certificate for `vpn-test.example.com` proves the name existed, not that it still resolves.
  Step 3 and step 5 sort that out.
- Wildcard certificates hide individual hostnames; private CAs are not logged at all.
- For continuous coverage, subscribe to a certificate transparency monitor so a new certificate
  for your domains raises an alert the day it is issued. It also catches certificates you did
  not request.

## 3. DNS zone export and review

The zone file is the best single source: every name you publish is in it.

```bash
ZONE="example.com"
RUN="/srv/easm/runs/$(date -u +%Y-%m-%d)"

# Azure DNS
az network dns record-set list --resource-group rg-dns --zone-name "$ZONE" --output json > "${RUN}/zone-azure.json"

# Amazon Route 53 (find the zone ID with: aws route53 list-hosted-zones)
aws route53 list-resource-record-sets --hosted-zone-id Z0123456789ABCDEFGHIJ --output json > "${RUN}/zone-aws.json"

# Google Cloud DNS
gcloud dns record-sets list --zone=example-com --format=json > "${RUN}/zone-gcp.json"

# BIND or Windows DNS: zone transfer from a host on the server's allow-transfer list
dig @ns1.internal.example.com "$ZONE" AXFR > "${RUN}/zone-axfr.txt"
```

Test from an internet host that a zone transfer is **refused**. An open transfer hands the whole
list to anyone:

```bash
for ns in $(dig +short example.com NS); do
    printf '%s: ' "$ns"
    dig @"$ns" example.com AXFR +timeout=5 +tries=1 | grep -E 'Transfer failed|XFR size|communications error' || echo 'check manually'
done
```

`Transfer failed.` is the pass result. `XFR size` means the transfer worked: restrict it to your
secondary servers.

Review each record:

| Record | Question |
| :--- | :--- |
| `A` / `AAAA` | Is the address in a range or cloud account you own today? |
| `CNAME` | Does the target still exist, and is it yours? (step 5) |
| `NS` (delegations) | Is the delegated zone still hosted in an account you control? |
| `MX`, SPF `include:` | Is every mail provider still under contract? See [email authentication](../administration/email-authentication-deployment.md) |
| Wildcard `*` | Is it needed? A wildcard makes every typo resolve and hides dangling names |
| Names such as `test`, `dev`, `old`, `vpn`, `admin` | Should this be on the public internet at all? |

Background: [DNS](../../fundamentals/dns.md).

## 4. Cloud public endpoint export

Ask each cloud for everything with a public address. Run this across **all** subscriptions,
accounts and projects, not only the ones you know.

```bash
RUN="/srv/easm/runs/$(date -u +%Y-%m-%d)"

# Azure: public IPs in every subscription you can read (needs the resource-graph extension).
# One call returns at most 1000 rows: for a larger estate repeat with --skip-token.
az graph query --first 1000 -q "Resources
| where type =~ 'microsoft.network/publicipaddresses'
| project id, subscriptionId, resourceGroup, name, ip = tostring(properties.ipAddress), fqdn = tostring(properties.dnsSettings.fqdn), attachedTo = tostring(properties.ipConfiguration.id)
| order by id asc" \
    --output json > "${RUN}/cloud-azure-publicip.json"

# AWS, per account and region: Elastic IPs, public addresses on interfaces, internet-facing load balancers
aws ec2 describe-addresses --query 'Addresses[].[PublicIp,InstanceId,NetworkInterfaceId]' --output text > "${RUN}/cloud-aws-eip.txt"
aws ec2 describe-network-interfaces --query 'NetworkInterfaces[?Association.PublicIp].[Association.PublicIp,NetworkInterfaceId,Description]' --output text > "${RUN}/cloud-aws-eni.txt"
aws elbv2 describe-load-balancers --query "LoadBalancers[?Scheme=='internet-facing'].[DNSName,LoadBalancerName]" --output text > "${RUN}/cloud-aws-elb.txt"
# Classic Load Balancers are a separate API
aws elb describe-load-balancers --query "LoadBalancerDescriptions[?Scheme=='internet-facing'].[DNSName,LoadBalancerName]" --output text >> "${RUN}/cloud-aws-elb.txt"

# GCP: reserved static addresses (internal and external) across the organization. Ephemeral
# external IPs on VMs and load balancers are not in this export: list instances and forwarding
# rules per project for those. Needs cloudasset.assets.searchAllResources on the organization.
gcloud asset search-all-resources --scope=organizations/123456789012 \
    --asset-types=compute.googleapis.com/Address --format=json > "${RUN}/cloud-gcp-addresses.json"
```

Public addresses are only part of it. Platform services publish **hostnames** that never appear
in an IP export: Azure App Service (`*.azurewebsites.net`), Azure Front Door and CDN endpoints,
storage static websites, Amazon CloudFront distributions, S3 website endpoints, API gateways,
Cloud Run services. List those per service and add their names to the inventory. For Azure see
[Azure NSG compliance](azure-nsg-compliance.md) and the [Azure posture audit](azure-posture-audit.md).

Merge the outputs of steps 2 to 4 into one name list. Check the JSON key names against your own
exports once: CLI output formats change between versions.

```bash
# Names from the zone exports of step 3 (skip the lines for providers you do not use)
{
    jq -r '.ResourceRecordSets[].Name' "${RUN}/zone-aws.json"
    jq -r '.[].name' "${RUN}/zone-gcp.json"
    jq -r '.[].fqdn' "${RUN}/zone-azure.json"
    awk '$3 == "IN" {print $1}' "${RUN}/zone-axfr.txt"
} | sed 's/\.$//' | tr 'A-Z' 'a-z' | LC_ALL=C sort -u > "${RUN}/zone-names.txt"

# Names from the cloud exports of step 4
{
    jq -r '(.data? // .)[] | .fqdn // empty' "${RUN}/cloud-azure-publicip.json"
    awk '{print $1}' "${RUN}/cloud-aws-elb.txt"
} | tr 'A-Z' 'a-z' | LC_ALL=C sort -u > "${RUN}/cloud-names.txt"

cat "${RUN}/ct-names.txt" "${RUN}/zone-names.txt" "${RUN}/cloud-names.txt" | LC_ALL=C sort -u > "${RUN}/names.txt"
```

Addresses that belong to you go into `seeds/ranges.txt`, the scope file of the
[scheduled outside-in port scan](../hardening/perimeter-firewall-hardening.md#8-scheduled-outside-in-scan-with-diff).

## 5. Dangling DNS and subdomain takeover

A record is **dangling** when it still points at a resource that has been deleted. If the target
is a name that anyone can register again at the provider (a web app name, a storage account, a
bucket, a CDN endpoint), an attacker claims it and serves content on your subdomain: phishing
pages, cookie theft for the parent domain, valid certificates in your name.

```bash
#!/usr/bin/env bash
# Flag CNAME records whose target no longer resolves. Read-only DNS lookups.
set -euo pipefail

NAMES="${1:?usage: dangling.sh names.txt}"

while read -r name || [[ -n "$name" ]]; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    if ! out="$(dig +short "$name" CNAME)"; then
        printf 'ERROR     %s (DNS lookup failed)\n' "$name"; continue
    fi
    target="$(printf '%s\n' "$out" | head -n 1 | sed 's/\.$//')"
    [[ -z "$target" ]] && continue
    status="$(dig +noall +comments "$target" A | grep -o 'status: [A-Z]*' | head -n 1 || true)"
    case "$status" in
        "status: NXDOMAIN") printf 'DANGLING  %s -> %s\n' "$name" "$target" ;;
        "")                 printf 'UNKNOWN   %s -> %s (no answer)\n' "$name" "$target" ;;
        *)                  printf 'ok        %s -> %s (%s)\n' "$name" "$target" "$status" ;;
    esac
done < "$NAMES"
```

`NXDOMAIN` on a provider-owned suffix is the clear case. Also check, by hand or by comparing with
the step 4 export:

| Pattern | Why it is risky |
| :--- | :--- |
| `CNAME` to a cloud suffix (`azurewebsites.net`, `cloudapp.azure.com`, `trafficmanager.net`, `blob.core.windows.net`, `azureedge.net`, `s3.amazonaws.com`, `s3-website-<region>.amazonaws.com`, `github.io` and similar) that returns the provider's "not found" page | The resource name may be free to claim even though DNS still resolves |
| `A` record to a cloud public IP that is not in your current export | The address was released and can be assigned to another customer |
| `NS` delegation to a DNS provider where the zone no longer exists | Whoever creates that zone at the provider controls the whole subdomain |
| `MX` for a cancelled mail service | Whoever takes over the service can receive mail for the name |

**Fix:** delete the DNS record first, then confirm nothing depended on it. **Prevent:**

- Remove the DNS record **before** deleting the cloud resource, as a step in the decommission
  checklist.
- Use provider features that tie the record to the resource: Azure DNS alias records and Azure
  App Service domain verification IDs (`asuid` TXT records). Route 53 alias records follow address
  changes of the target, but AWS does not document that they are cleared when the target is
  deleted, so they do not replace the decommission step. CloudFront will not attach an alternate
  domain name without a valid certificate for it, which blocks the simple takeover there.
- Put resource locks or deletion policies on anything that has a custom domain.
- Run this check on every scheduled run, not once.

## 6. Web triage: admin panels and default pages

Request the front page of every name over HTTPS and HTTP (following at most three redirects)
and record the status code, final URL and title. The list of titles is where forgotten systems
show up.

```bash
#!/usr/bin/env bash
# One GET per hostname over HTTPS and HTTP: status code, final URL, page title. Own hosts only.
# -k: triage must also see hosts with broken certificates. A status of 000 means no response.
set -euo pipefail

NAMES="${1:?usage: web-triage.sh names.txt}"

while read -r host || [[ -n "$host" ]]; do
    [[ -z "$host" || "$host" == \#* ]] && continue
    for scheme in https http; do
        body="$(curl -s -k -L --max-time 10 --max-redirs 3 -w '\n%{http_code} %{url_effective}' "${scheme}://${host}/" || true)"
        meta="$(printf '%s' "$body" | tail -n 1)"
        title="$(printf '%s' "$body" | grep -o -i '<title[^>]*>[^<]*' | head -n 1 | sed 's/<[^>]*>//' || true)"
        printf '%s\t%s\t%s\n' "${scheme}://${host}" "$meta" "${title:-}"
    done
done < "$NAMES"
```

ProjectDiscovery `httpx` does the same faster and adds technology detection
(`httpx -l names.txt -status-code -title -tech-detect -json -o web.json`).

| Finding | Action |
| :--- | :--- |
| Login page of a device or product (firewall, VPN, hypervisor, storage, printer, camera) | Move behind VPN or an access proxy; see [network device management-plane hardening](../hardening/network-device-management-plane-hardening.md) |
| Application admin paths answer from the internet (`/admin`, `/wp-login.php`, `/manager/html`, `/phpmyadmin`, `/actuator`, `/server-status`) | Restrict by source address or identity-aware proxy |
| Default page ("Welcome to nginx!", "Apache2 Debian Default Page: It works", the IIS default page) | The host has no purpose: decommission, or finish the deployment |
| Directory listing, `.git/`, backup or `.env` files | Remove, then rotate any secret that was exposed |
| Plain HTTP with no redirect to HTTPS | Redirect and add HSTS |
| A product and version banner with known-exploited CVEs | Patch on the emergency timeline; see the CISA KEV catalogue |
| Test or staging site with production data | Take off the internet |

Request only the front page and a short list of well-known paths on your own hosts. Content
discovery by brute force belongs in a scoped
[web application security test](../hardening/web-app-security-testing.md).

## 7. TLS and header regression check

```bash
HOST="www.example.com"

# Certificate subject, issuer and expiry
openssl s_client -connect "${HOST}:443" -servername "$HOST" </dev/null 2>/dev/null |
    openssl x509 -noout -subject -issuer -enddate

# Exits non-zero if the certificate expires within 21 days (1814400 seconds), zero otherwise
openssl s_client -connect "${HOST}:443" -servername "$HOST" </dev/null 2>/dev/null |
    openssl x509 -noout -checkend 1814400

# Protocols and cipher suites offered
nmap -Pn -p 443 --script ssl-enum-ciphers "$HOST"

# Security headers present on the front page
curl -s -I "https://${HOST}/" | grep -i -E '^(strict-transport-security|content-security-policy|x-content-type-options|x-frame-options|referrer-policy|server|x-powered-by):'
```

Pass: certificate valid for more than 21 days and issued by an expected CA; TLS 1.2 and 1.3 only;
no cipher graded below `A` by `ssl-enum-ciphers`; `Strict-Transport-Security` and
`X-Content-Type-Options: nosniff` present; a Content Security Policy on applications; no version
numbers in `Server` or `X-Powered-By`. Store the output per host and diff it between runs: the
regression (a header that disappeared after a deployment, a protocol that came back) is the
finding. `testssl.sh` gives a deeper per-host report when you need one.

Background: [TLS/SSL](../../fundamentals/networking/tls-ssl.md) ·
[HTTP security headers](../../fundamentals/web-apps/http-security-headers.md) ·
[TLS certificate deployment](../administration/tls-certificate-deployment.md).

## 8. Publish `security.txt`

RFC 9116 defines a file that tells a finder how to report a vulnerability. Without it, reports
about your exposed assets go to the wrong mailbox or are never sent.

```text
# Served at https://example.com/.well-known/security.txt over HTTPS, as text/plain
Contact: mailto:security@example.com
Contact: https://example.com/security/report
Expires: 2027-06-30T00:00:00Z
Preferred-Languages: en
Policy: https://example.com/security/policy
Canonical: https://example.com/.well-known/security.txt
```

`Contact` and `Expires` are required. RFC 9116 recommends an `Expires` date less than a year
ahead: put the renewal in the same calendar as certificate renewals. Check it:

```bash
curl -s -i "https://example.com/.well-known/security.txt" | head -n 20
```

## 9. Schedule, diff and alert

A one-time inventory is out of date within weeks. Run steps 2 to 7 on a schedule (weekly is a
reasonable start; the port scan in the perimeter page runs daily) and alert on the difference.

```bash
#!/usr/bin/env bash
# Compare today's name list with the previous run. Lines printed are new or removed names.
set -euo pipefail

BASE="/srv/easm/runs"
TODAY="${BASE}/$(date -u +%Y-%m-%d)/names.txt"
PREV="$(find "$BASE" -mindepth 2 -maxdepth 2 -name names.txt ! -path "$TODAY" | sort | tail -n 1)"

[[ -n "$PREV" ]] || { echo "no previous run to compare with" >&2; exit 0; }

[[ -f "$TODAY" ]] || { echo "no names.txt for today's run" >&2; exit 1; }

# comm needs both inputs sorted in the same locale; cron and an interactive shell often differ
export LC_ALL=C
comm -13 <(sort -u "$PREV") <(sort -u "$TODAY") | sed 's/^/NEW      /'
comm -23 <(sort -u "$PREV") <(sort -u "$TODAY") | sed 's/^/REMOVED  /'
```

| Change | Alert | Action |
| :--- | :--- | :--- |
| New hostname or public address | Ticket to the platform owner | Identify the owner, add to inventory or remove |
| `DANGLING` line from step 5 | Page the on-call engineer | Delete the record today |
| New certificate for your domain from an unexpected CA | Ticket to security | Confirm who requested it; revoke if nobody did |
| New open port (perimeter scan diff) | Ticket; page for admin, database, RDP, SMB | Close or justify |
| Certificate expires within 21 days | Ticket to the service owner | Renew |
| Header or TLS regression | Ticket to the service owner | Fix in the next release |

Inventory record: keep at least these fields per asset.

| Field | Example |
| :--- | :--- |
| Name and addresses | `portal.example.com`, `203.0.113.20` |
| Hosting | Azure subscription `prod-web`, resource group `rg-portal` |
| Owner (team and person) | Customer Platform, named service owner |
| Purpose and data classification | Customer portal, personal data |
| Exposed services | 443/tcp HTTPS |
| Authentication in front of it | Entra ID sign-in with MFA |
| Source and last seen | DNS zone export, 2026-12-01 |

Managed services do the discovery and monitoring for you if you prefer to buy it: Microsoft
Defender External Attack Surface Management, internet-scan monitors such as Shodan Monitor, and (for eligible
United States organizations) CISA's free Cyber Hygiene vulnerability scanning. They do not
replace the owner field: only you can supply that.

## Verification checklist

- [ ] Every registered domain, IP range and cloud account is in the seed files, with the source
      it came from.
- [ ] A zone transfer attempt from the internet is refused by every authoritative name server.
- [ ] Every name in the inventory has an owner; names without one are scheduled for removal.
- [ ] The dangling DNS check returns no `DANGLING` lines.
- [ ] No device or application admin interface answers from the internet.
- [ ] No certificate expires within 21 days; no host offers TLS 1.0 or 1.1.
- [ ] `https://<main domain>/.well-known/security.txt` is served with a current `Expires` date.
- [ ] The scheduled run has produced a diff for two consecutive periods, and a test record you
      added on purpose raised a `NEW` alert.

ATT&CK relevance: an accurate inventory takes away what an attacker gains from **T1593** (search
open websites and domains) and limits **T1190** (exploit public-facing application) by removing
forgotten services; the dangling DNS check prevents **T1584** (compromise infrastructure, here
by subdomain takeover).

## Related

- [Perimeter firewall and internet edge hardening](../hardening/perimeter-firewall-hardening.md)
- [OSINT and active reconnaissance (offensive view)](../../offensive/osint-active-recon.md)
- [Passive web OSINT](../../offensive/passive-web-osint.md)
- [Azure NSG compliance](azure-nsg-compliance.md)
- [TLS certificate deployment](../administration/tls-certificate-deployment.md)
- [Email authentication deployment (SPF, DKIM, DMARC)](../administration/email-authentication-deployment.md)
- [OSINT concept](../../fundamentals/concepts/osint.md)
- [Vulnerability management](../../fundamentals/concepts/vulnerability-management.md)

## Sources

- [RFC 9162 — Certificate Transparency Version 2.0](https://www.rfc-editor.org/rfc/rfc9162)
- [Chrome Certificate Transparency Policy](https://googlechrome.github.io/CertificateTransparency/ct_policy.html)
- [crt.sh — certificate search (Sectigo)](https://crt.sh/)
- [RFC 5936 — DNS Zone Transfer Protocol (AXFR)](https://www.rfc-editor.org/rfc/rfc5936)
- [Microsoft Learn — Prevent dangling DNS entries and avoid subdomain takeover](https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover)
- [Microsoft Learn — az network dns record-set](https://learn.microsoft.com/en-us/cli/azure/network/dns/record-set)
- [Microsoft Learn — Azure Resource Graph: az graph query](https://learn.microsoft.com/en-us/cli/azure/graph)
- [AWS CLI — route53 list-resource-record-sets](https://docs.aws.amazon.com/cli/latest/reference/route53/list-resource-record-sets.html)
- [AWS CLI — ec2 describe-addresses](https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-addresses.html)
- [AWS CLI — elbv2 describe-load-balancers](https://docs.aws.amazon.com/cli/latest/reference/elbv2/describe-load-balancers.html)
- [AWS CLI — elb describe-load-balancers (Classic)](https://docs.aws.amazon.com/cli/latest/reference/elb/describe-load-balancers.html)
- [AWS — CloudFront: alternate domain names (CNAMEs)](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html)
- [AWS — Route 53: choosing between alias and non-alias records](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resource-record-sets-choosing-alias-non-alias.html)
- [Google Cloud — gcloud dns record-sets list](https://docs.cloud.google.com/sdk/gcloud/reference/dns/record-sets/list)
- [Google Cloud — gcloud asset search-all-resources](https://docs.cloud.google.com/sdk/gcloud/reference/asset/search-all-resources)
- [OWASP Web Security Testing Guide v4.2 — Test for Subdomain Takeover](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)
- [ProjectDiscovery — httpx usage](https://docs.projectdiscovery.io/opensource/httpx/usage)
- [ISC BIND 9 — dig manual page](https://bind9.readthedocs.io/en/latest/manpages.html)
- [Microsoft Learn — Azure Resource Graph: working with large data sets](https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/work-with-data)
- [OpenSSL — openssl-x509 manual](https://docs.openssl.org/master/man1/openssl-x509/)
- [Nmap — ssl-enum-ciphers script](https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html)
- [RFC 9116 — A File Format to Aid in Security Vulnerability Disclosure (security.txt)](https://www.rfc-editor.org/rfc/rfc9116)
- [Microsoft Learn — Defender External Attack Surface Management overview](https://learn.microsoft.com/en-us/azure/external-attack-surface-management/overview)
- [CISA — Cyber Hygiene Services](https://www.cisa.gov/cyber-hygiene-services)
- [CISA — Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
