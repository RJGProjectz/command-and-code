---
title: Harden the Azure Network Attack Surface (Public IPs, Bastion and JIT, Private Endpoints, Azure Firewall, Routing, DDoS, Gateways, Flow Logs)
type: workflow
platforms: [Azure]
languages: [Bash, KQL]
tasks: [Hardening, Assurance]
category: Workflow
security_domain: Network
author: RJGProjectz
date_created: 2026-12-02
last_updated: 2026-12-02
tags: [azure, network, hardening, public-ip, management-ports, azure-bastion, just-in-time-access, private-endpoint, private-link, azure-firewall, firewall-policy, forced-tunnelling, user-defined-routes, ddos-protection, hub-spoke, virtual-wan, vpn-gateway, expressroute, vnet-flow-logs, resource-graph, mcsb]
aliases: [Azure network hardening, Azure network security, public IP inventory, open management ports, Azure Bastion, JIT VM access, private endpoint, publicNetworkAccess Disabled, Azure Firewall policy, threat intelligence mode, IDPS, forced tunneling, UDR, route table, default outbound access, private subnet, DDoS Network Protection, hub and spoke, secured virtual hub, custom IPsec policy, ExpressRoute MACsec, VNet flow logs, MCSB NS]
difficulty: advanced
verified: true
last_verified: 2026-12-02
---

# Harden the Azure Network Attack Surface (Public IPs, Bastion and JIT, Private Endpoints, Azure Firewall, Routing, DDoS, Gateways, Flow Logs)
> **Created**: 2026-12-02T04:40:00Z
> **Last Modified**: 2026-12-02T04:40:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: VALIDATE BEFORE EXECUTION**
> Route tables, firewall policy and public network access settings can cut off workloads,
> administrators and site-to-site connectivity at once. Check commands here are read-only; lines
> marked `# CHANGE` alter the environment. Apply each change to one test subnet or one resource
> first, in a change window, and keep the previous value. Commands were checked against Microsoft
> documentation, not run in a lab: confirm them for your CLI version.

**Trigger:** you own or inherit Azure subscriptions with virtual networks, a Defender for Cloud
recommendation names an exposed port or public endpoint, or a review found a virtual machine or
data service reachable from the internet.

**Goal:** nothing is reachable from the internet unless it is listed and intended, administrators
reach virtual machines without public RDP or SSH, data services answer only on private addresses,
outbound traffic passes a firewall you control, and network logs exist to prove all of it.

Background: [Azure virtual network security](../../fundamentals/cloud/azure-vnet-security.md).
Network security group rules are covered in [Azure networking](../../platforms/azure/networking.md)
and the [Azure security baseline](cloud-azure-security-baseline.md); this page covers the rest.

| # | Control | Stops | MCSB |
| :--- | :--- | :--- | :--- |
| 1 | Inventory of public IPs and internet-facing inbound rules | Forgotten exposed services | NS-1 |
| 2 | Azure Bastion and just-in-time access instead of public RDP/SSH | Brute force and exploitation of management ports | NS-1, PA-2 |
| 3 | Private endpoints, public network access disabled on data services | Data access from the internet with a stolen key or token | NS-2 |
| 4 | Azure Firewall policy: threat intelligence and IDPS in deny mode, FQDN-based egress rules | Command-and-control traffic, unfiltered outbound | NS-3, NS-4 |
| 5 | Default route to the firewall on every workload subnet; no default outbound access | Traffic that bypasses inspection | NS-3 |
| 6 | DDoS Protection on virtual networks with public IPs | Volumetric and protocol attacks | NS-5 |
| 7 | Hub-and-spoke or Virtual WAN secured hub: spokes reach each other only through the firewall | Lateral movement between workloads | NS-1 |
| 8 | VPN and ExpressRoute gateways: strong IPsec policy, encryption over ExpressRoute | Interception or downgrade of hybrid traffic | NS-9 |
| 9 | Virtual network flow logs and resource logs in Log Analytics | Undetected exposure or movement | LT-4 |

The Resource Graph queries need the `resource-graph` CLI extension and Reader on the subscriptions.
They return only the first page of results: pass `--first` (1 to 1000) and page with `--skip-token`
beyond that. The `az network bastion` and `az network firewall` commands need the `bastion` and
`azure-firewall` extensions.

```bash
az extension add --name resource-graph --upgrade
set +H   # interactive Bash: stop '!' history expansion breaking the !~ and !in~ operators in the queries below
RG="rg-network"; LOCATION="westeurope"
```

## 1. Inventory what the internet can reach

```bash
# Every public IP address and what it is attached to (empty attachedTo AND empty natGateway = unused: delete it)
az graph query --first 1000 --query data -o table -q "resources
| where type =~ 'microsoft.network/publicipaddresses'
| project name, resourceGroup, ip = tostring(properties.ipAddress), sku = tostring(sku.name),
    attachedTo = tostring(properties.ipConfiguration.id),
    natGateway = tostring(properties.natGateway.id)
| order by attachedTo asc"

# Network interfaces with a public IP directly on a virtual machine
az graph query --first 1000 --query data -o table -q "resources
| where type =~ 'microsoft.network/networkinterfaces'
| mv-expand ipconfig = properties.ipConfigurations
| where isnotempty(ipconfig.properties.publicIPAddress.id)
| project nic = name, resourceGroup, vm = tostring(properties.virtualMachine.id),
    publicIp = tostring(ipconfig.properties.publicIPAddress.id)"

# Every inbound Allow rule whose source is the internet
az graph query --first 1000 --query data -o table -q "resources
| where type =~ 'microsoft.network/networksecuritygroups'
| mv-expand rule = properties.securityRules limit 2000
| where rule.properties.access =~ 'Allow' and rule.properties.direction =~ 'Inbound'
| extend src = tostring(rule.properties.sourceAddressPrefix),
    srcList = tostring(rule.properties.sourceAddressPrefixes)
| where src in~ ('*', 'Internet', '0.0.0.0/0') or srcList contains '0.0.0.0/0' or srcList contains 'Internet'
| project nsg = name, resourceGroup, rule = tostring(rule.name),
    priority = toint(rule.properties.priority), src,
    port = tostring(rule.properties.destinationPortRange),
    portList = tostring(rule.properties.destinationPortRanges)"
```

| Finding | Action |
| :--- | :--- |
| Public IP attached to nothing | Delete it |
| Public IP on a virtual machine NIC | Remove it (section 2); publish services through a load balancer, Application Gateway or the firewall |
| Internet rule on 22, 3389, 5985 or 5986 | Remove it (section 2) |
| Internet rule on a database or file port (1433, 3306, 5432, 27017, 445) | Remove it; use a private endpoint or private connectivity |
| Internet rule on 80 or 443 | Keep only where a web application firewall is in front (Application Gateway WAF or Front Door) |
| Rule with port `*` or a wide range | Narrow to the ports the service uses |

An NSG rule only matters where the NSG is associated: check effective rules on the NIC
([Azure networking, section 3](../../platforms/azure/networking.md#3-effective-rules-and-routes-on-a-nic)).
Keep the result as the Azure part of your
[external attack surface inventory](../assurance/external-attack-surface-inventory.md).

## 2. Replace public RDP and SSH with Bastion and just-in-time access

A management port open to the internet is found by scanners within minutes. Use one of these
instead:

| Option | What it does | Needs |
| :--- | :--- | :--- |
| Azure Bastion | Managed jump service in the hub network; the virtual machine has no public IP, the session runs over TLS to the Bastion host | A subnet named `AzureBastionSubnet`, /26 or larger |
| Just-in-time VM access | NSG rules keep management ports closed; an approved request opens them for one source address for a limited time. JIT can also drive Azure Firewall, but only a firewall with classic rules, not one that uses a firewall policy (section 4) | Defender for Servers Plan 2 |
| Private connectivity | Administrators arrive over VPN or ExpressRoute and connect to private addresses | A gateway (section 8) |

```bash
# Bastion hosts and their riskier features
az network bastion list -o table \
  --query "[].{name:name, rg:resourceGroup, sku:sku.name, copyPasteOff:disableCopyPaste, shareableLink:enableShareableLink, tunneling:enableTunneling, ipConnect:enableIpConnect}"

# Just-in-time policies and the virtual machines they cover
az security jit-policy list --query "[].{policy:name, location:location, vms:virtualMachines[].id}" -o json
```

Bastion settings:

- Shareable links off unless a documented process needs them: a link lets anyone who has it reach
  the sign-in prompt of the virtual machine.
- Copy and paste off for hosts that reach sensitive systems (Standard SKU and higher).
- Send `BastionAuditLogs` to Log Analytics (section 9).
- On the target subnets, allow 3389 and 22 inbound **only** from the `AzureBastionSubnet` address
  range.
- Sign in to the virtual machines with Entra ID accounts where the operating system supports it,
  so Conditional Access and MFA apply to the session.

```bash
# CHANGE: remove the public IP from a virtual machine NIC once Bastion or JIT works
az network nic ip-config update --resource-group "$RG" --nic-name "vm1-nic" --name "ipconfig1" \
  --public-ip-address null
```

Stop the exposure coming back: assign the built-in Azure Policy definition *Network interfaces
should not have public IPs* with the deny effect at the management group, with exemptions for the
few resources that need one.

## 3. Private endpoints and public network access

Storage accounts, Key Vault, SQL and most other platform services answer on a public endpoint by
default. A key, SAS token or stolen credential is then enough to read the data from anywhere.

```bash
az graph query --first 1000 --query data -o table -q "resources
| where type in~ ('microsoft.storage/storageaccounts', 'microsoft.keyvault/vaults',
    'microsoft.sql/servers', 'microsoft.documentdb/databaseaccounts',
    'microsoft.containerregistry/registries', 'microsoft.web/sites')
| extend publicAccess = tostring(properties.publicNetworkAccess),
    defaultAction = tostring(properties.networkAcls.defaultAction),
    acrDefaultAction = tostring(properties.networkRuleSet.defaultAction),
    privateEndpoints = array_length(properties.privateEndpointConnections)
| where publicAccess !~ 'Disabled'
| project name, resourceType = type, resourceGroup, publicAccess, defaultAction, acrDefaultAction, privateEndpoints
| order by resourceType asc"
```

| Result | Meaning |
| :--- | :--- |
| `publicAccess` empty or `Enabled`, and `defaultAction` (storage, Key Vault) or `acrDefaultAction` (container registry) empty or `Allow` | Open to the internet: fix. For SQL servers, Cosmos DB and App Service these two columns are always empty: check their firewall rules, IP rules or access restrictions separately |
| `publicAccess` `Enabled`, `defaultAction` `Deny` | Resource firewall with an allow list: acceptable as a step, review the list |
| `privateEndpoints` greater than 0 but public access still enabled | The private endpoint was added and the public door left open: close it |

Order of work for each resource: create the private endpoint, fix DNS, test from inside, then
disable public access.

```bash
# CHANGE: private endpoint for the blob service of one storage account, with its private DNS zone
SA_ID=$(az storage account show --resource-group "$RG" --name "stexample01" --query id -o tsv)
az network private-endpoint create --resource-group "$RG" --name "pe-stexample01-blob" \
  --vnet-name "vnet-spoke1" --subnet "snet-private-endpoints" \
  --private-connection-resource-id "$SA_ID" --group-id blob --connection-name "pe-stexample01-blob"
az network private-dns zone create --resource-group "$RG" --name "privatelink.blob.core.windows.net"
az network private-dns link vnet create --resource-group "$RG" --name "link-spoke1" \
  --zone-name "privatelink.blob.core.windows.net" --virtual-network "vnet-spoke1" --registration-enabled false
az network private-endpoint dns-zone-group create --resource-group "$RG" \
  --endpoint-name "pe-stexample01-blob" --name "default" \
  --private-dns-zone "privatelink.blob.core.windows.net" --zone-name "blob"

# Test from a virtual machine inside the network: the name must resolve to a private address
nslookup stexample01.blob.core.windows.net

# CHANGE: close the public endpoint
az storage account update --resource-group "$RG" --name "stexample01" --public-network-access Disabled
az keyvault update --resource-group "$RG" --name "kv-example01" --public-network-access Disabled
az sql server update --resource-group "$RG" --name "sql-example01" --enable-public-network false
az cosmosdb update --resource-group "$RG" --name "cosmos-example01" --public-network-access DISABLED
az acr update --name "acrexample01" --public-network-enabled false   # Premium tier: private endpoints exist only there
```

Points that are often missed:

- Each sub-resource needs its own private endpoint: `blob`, `file` and `dfs` on a storage account
  are three endpoints.
- DNS is where it fails. Every network that must resolve the name (spokes, on-premises through a
  DNS forwarder or Azure DNS Private Resolver) needs the `privatelink` zone.
- NSGs and route tables do not apply to private endpoints until the subnet has private endpoint
  network policies enabled:
  `az network vnet subnet update --resource-group "$RG" --vnet-name "vnet-spoke1" --name "snet-private-endpoints" --private-endpoint-network-policies Enabled`.
  Even then the `0.0.0.0/0` route from section 5 does not steer traffic for a private endpoint
  through the firewall: add a route for the private endpoint subnet prefix.
- Review private endpoint connections on each resource (`az network private-endpoint-connection
  list --id "$SA_ID"`). A connection approved from a network you do not know is a data path out.
- Enforce with Azure Policy: the built-in definitions that deny or disable public network access
  per service, assigned at the management group.

Per-service detail: [storage](../../platforms/azure/storage.md#4-network-access-change) and
[Key Vault](../../platforms/azure/keys-secrets.md#6-network-restriction-change).

## 4. Azure Firewall and Firewall Manager policy

```bash
# Firewall policies and their protective settings
az graph query --first 1000 --query data -o table -q "resources
| where type =~ 'microsoft.network/firewallpolicies'
| project name, resourceGroup, tier = tostring(properties.sku.tier),
    threatIntel = tostring(properties.threatIntelMode),
    idps = tostring(properties.intrusionDetection.mode),
    dnsProxy = tostring(properties.dnsSettings.enableProxy),
    tlsInspection = isnotempty(properties.transportSecurity.certificateAuthority.name),
    parentPolicy = tostring(properties.basePolicy.id)"

# Firewalls with no policy attached still use classic rules: migrate them to a policy
az graph query --first 1000 --query data -o table -q "resources
| where type =~ 'microsoft.network/azurefirewalls'
| project name, resourceGroup, tier = tostring(properties.sku.tier),
    policy = tostring(properties.firewallPolicy.id),
    classicThreatIntel = tostring(properties.threatIntelMode)"
```

| Setting | Target | Notes |
| :--- | :--- | :--- |
| Threat intelligence mode | `Deny` | The default is `Alert`: known-bad addresses and domains are logged but allowed |
| IDPS mode (Premium) | `Deny` (alert and deny) | Run in `Alert` first, review signature hits, then switch |
| TLS inspection (Premium) | On for outbound application rules | Needs an intermediate CA certificate in Key Vault that clients trust; exclude categories you must not decrypt |
| DNS proxy | Enabled, clients use the firewall as DNS server | Required for reliable FQDN filtering in network rules |
| Outbound rules | Application rules by FQDN, FQDN tag or web category | No network rule that allows any source to any destination on 443 |
| Inbound (DNAT) rules | Named source addresses | Publish HTTP and HTTPS through Application Gateway WAF or Front Door, not DNAT |
| Policy hierarchy | A parent policy with the organization's base rules; child policies per hub or environment | Child policies inherit the parent's network and application rule collections, which always take priority over the child's own. NAT rule collections are not inherited |

```bash
# CHANGE: deny mode for threat intelligence and IDPS, DNS proxy on (IDPS needs a Premium policy)
az network firewall policy update --resource-group "$RG" --name "fwpol-hub" \
  --threat-intel-mode Deny --idps-mode Deny --enable-dns-proxy true
```

The `az network firewall` commands need the `azure-firewall` extension. Log queries for denied
flows: [Azure networking, section 6](../../platforms/azure/networking.md#6-azure-firewall-logs).
General rule-base hygiene: [perimeter firewall hardening](perimeter-firewall-hardening.md).

## 5. Force traffic through the firewall

A firewall only inspects what is routed to it. Each workload subnet needs a route table that sends
`0.0.0.0/0` to the firewall's private address, and no other way out.

```bash
# Workload subnets and whether they have an NSG, a route table and default outbound access
az graph query --first 1000 --query data -o table -q "resources
| where type =~ 'microsoft.network/virtualnetworks'
| mv-expand subnet = properties.subnets limit 2000
| extend subnetName = tostring(subnet.name)
| where subnetName !in~ ('GatewaySubnet', 'AzureFirewallSubnet', 'AzureFirewallManagementSubnet', 'AzureBastionSubnet', 'RouteServerSubnet')
| project vnet = name, resourceGroup, subnetName,
    hasNsg = isnotempty(subnet.properties.networkSecurityGroup.id),
    hasRouteTable = isnotempty(subnet.properties.routeTable.id),
    hasNatGateway = isnotempty(subnet.properties.natGateway.id),
    defaultOutbound = tostring(subnet.properties.defaultOutboundAccess)"

# Where each route table sends the default route
az graph query --first 1000 --query data -o table -q "resources
| where type =~ 'microsoft.network/routetables'
| mv-expand route = properties.routes limit 2000
| where route.properties.addressPrefix == '0.0.0.0/0'
| project routeTable = name, resourceGroup,
    nextHopType = tostring(route.properties.nextHopType),
    nextHop = tostring(route.properties.nextHopIpAddress),
    gatewayRoutesDisabled = tostring(properties.disableBgpRoutePropagation)"
```

| Finding | Action |
| :--- | :--- |
| Workload subnet with no route table | Associate one with a default route to the firewall |
| Default route with next hop type `Internet` | Replace with `VirtualAppliance` and the firewall's private IP, unless the subnet is a documented exception |
| `gatewayRoutesDisabled` false on a spoke route table | Set it to true so routes learned from VPN or ExpressRoute cannot override the path through the firewall |
| `defaultOutbound` empty or `true` | The subnet can use Azure's default outbound access. Make it a private subnet and give it explicit egress (firewall, NAT gateway) |
| Subnet with no NSG | Associate one; NSGs remain the control inside the virtual network |

```bash
# CHANGE: route table for a spoke subnet with the default route to the firewall
az network route-table create --resource-group "$RG" --name "rt-spoke1" --location "$LOCATION" \
  --disable-bgp-route-propagation true
az network route-table route create --resource-group "$RG" --route-table-name "rt-spoke1" --name "default-to-firewall" \
  --address-prefix 0.0.0.0/0 --next-hop-type VirtualAppliance --next-hop-ip-address 10.0.0.4
az network vnet subnet update --resource-group "$RG" --vnet-name "vnet-spoke1" --name "snet-app" \
  --route-table "rt-spoke1" --default-outbound false
```

Confirm on a running virtual machine with
`az network nic show-effective-route-table` and `az network watcher show-next-hop`
([Azure networking, sections 3 and 4](../../platforms/azure/networking.md#3-effective-rules-and-routes-on-a-nic)).
To send internet-bound traffic to an on-premises firewall instead, configure Azure Firewall with a
management NIC (forced tunnelling) so its own management traffic keeps a direct path.

Azure Virtual Network Manager security admin rules are evaluated before NSG rules. Use them for a
small set of organization-wide denies (for example inbound RDP and SSH from the internet) that
workload teams cannot remove.

## 6. DDoS Protection

Every Azure public IP gets basic infrastructure protection. The paid tiers add tuning to your
traffic profile, telemetry and alerts. Rapid-response support and cost protection come only with
DDoS Network Protection.

| Tier | Scope | Use when |
| :--- | :--- | :--- |
| DDoS Network Protection | A plan linked to virtual networks; covers every public IP in them; one plan can serve several subscriptions in the tenant | You have many public IPs or internet-facing production workloads |
| DDoS IP Protection | Enabled per public IP | You have a few public IPs |

```bash
# Virtual networks and their DDoS plan
az graph query --first 1000 --query data -o table -q "resources
| where type =~ 'microsoft.network/virtualnetworks'
| project name, resourceGroup, ddosEnabled = tostring(properties.enableDdosProtection),
    plan = tostring(properties.ddosProtectionPlan.id)"

# CHANGE: create a plan and link a virtual network
az network ddos-protection create --resource-group "$RG" --name "ddos-plan-prod" --location "$LOCATION"
PLAN_ID=$(az network ddos-protection show --resource-group "$RG" --name "ddos-plan-prod" --query id -o tsv)
az network vnet update --resource-group "$RG" --name "vnet-hub" --ddos-protection true --ddos-protection-plan "$PLAN_ID"
```

- Send the public IP resource logs (`DDoSProtectionNotifications`, `DDoSMitigationFlowLogs`) to
  Log Analytics and alert on the metric *Under DDoS attack or not*. Microsoft scheduled the
  `DDoSMitigationReports` category for retirement in 2026: build reports from the flow logs.
- DDoS Protection covers network and transport layers. Application-layer floods need a web
  application firewall with rate limiting (Application Gateway WAF or Front Door).
- Detection content: [DoS and flood rules](../../detection/sigma/dos-flood.md).

## 7. Hub-and-spoke and Virtual WAN

- Shared network services (firewall, Bastion, gateways, DNS) live in the hub. Workloads live in
  spokes, one per application or environment.
- Spokes peer with the hub only. Peering is not transitive, so spoke-to-spoke traffic has to follow
  the route table to the firewall, where a rule must allow it.
- A direct spoke-to-spoke peering bypasses the firewall: each one needs a documented reason.
- With Virtual WAN, use a secured virtual hub with routing intent so internet and private traffic
  pass the hub firewall: see
  [SD-WAN hardening, section 7](sd-wan-hardening.md#7-inspect-local-internet-breakout).

```bash
# All peerings: look for spoke-to-spoke links and for peerings that are not Connected
az graph query --first 1000 --query data -o table -q "resources
| where type =~ 'microsoft.network/virtualnetworks'
| mv-expand peering = properties.virtualNetworkPeerings limit 2000
| project vnet = name, peer = tostring(split(tostring(peering.properties.remoteVirtualNetwork.id), '/')[8]),
    state = tostring(peering.properties.peeringState),
    forwardedTraffic = tostring(peering.properties.allowForwardedTraffic),
    gatewayTransit = tostring(peering.properties.allowGatewayTransit),
    useRemoteGateways = tostring(peering.properties.useRemoteGateways)"
```

Expected: `forwardedTraffic` true on both sides; on the spoke side `useRemoteGateways` true (when
the hub has a gateway); on the hub side `gatewayTransit` true.

## 8. VPN and ExpressRoute gateways

```bash
# Site-to-site connections: an empty policies list means Azure's default proposals are in use
az network vpn-connection list --resource-group "$RG" -o json \
  --query "[].{name:name, type:connectionType, protocol:connectionProtocol, bgp:enableBgp, policies:ipsecPolicies, policyBasedSelectors:usePolicyBasedTrafficSelectors}"

# Gateway SKU and point-to-site settings
az network vnet-gateway list --resource-group "$RG" -o json \
  --query "[].{name:name, type:gatewayType, sku:sku.name, activeActive:activeActive, p2sProtocols:vpnClientConfiguration.vpnClientProtocols, p2sAuth:vpnClientConfiguration.vpnAuthenticationTypes}"
```

| Item | Target |
| :--- | :--- |
| Gateway SKU | Not `Basic`: it has no custom IPsec/IKE policy, no BGP, and for point-to-site no OpenVPN, no Microsoft Entra ID and no RADIUS authentication |
| Site-to-site policy | IKEv2 with a custom policy; the default set also accepts older algorithms and DH groups |
| Pre-shared keys | Long, random, different per connection, kept in Key Vault |
| Point-to-site | OpenVPN with Microsoft Entra ID authentication so Conditional Access and MFA apply; no shared client certificate for all users |
| BGP | Advertise and accept only the prefixes you expect; filter on the on-premises router |
| ExpressRoute private peering | Not encrypted by default. Use MACsec on ExpressRoute Direct ports, or an IPsec tunnel over the private peering, where policy requires encryption in transit |
| ExpressRoute authorizations | Remove authorizations that are no longer used |

```bash
# CHANGE: custom IPsec/IKE policy on one connection (both ends must match; the tunnel resets)
az network vpn-connection ipsec-policy add --resource-group "$RG" --connection-name "conn-onprem-dc1" \
  --ike-encryption GCMAES256 --ike-integrity SHA384 --dh-group ECP384 \
  --ipsec-encryption GCMAES256 --ipsec-integrity GCMAES256 --pfs-group ECP384 \
  --sa-lifetime 27000 --sa-max-size 102400000

# ExpressRoute circuit authorizations
az network express-route auth list --resource-group "$RG" --circuit-name "er-circuit1" -o table
```

The on-premises end of the tunnel: [VPN gateway hardening](vpn-gateway-hardening.md).

## 9. Flow logs and resource logs

```bash
# Flow logs in one region: target, state, retention and Traffic Analytics
az network watcher flow-log list --location "$LOCATION" -o table \
  --query "[].{name:name, target:targetResourceId, enabled:enabled, retentionDays:retentionPolicy.days, trafficAnalytics:flowAnalyticsConfiguration.networkWatcherFlowAnalyticsConfiguration.enabled}"
```

- Use **virtual network flow logs**. NSG flow logs are being retired: new ones can no longer be
  created, so migrate the existing ones. Setup command:
  [Azure networking, section 5](../../platforms/azure/networking.md#5-flow-logs).
- Every virtual network with workloads has a flow log with Traffic Analytics and a retention
  period that matches your investigation needs.
- Send resource logs to Log Analytics from: Azure Firewall (resource-specific tables), Bastion,
  VPN and ExpressRoute gateways, Application Gateway and Front Door WAF, and public IPs under DDoS
  Protection.

```bash
# Diagnostic settings on one resource (repeat for firewall, Bastion, gateways)
FW_ID=$(az network firewall show --resource-group "$RG" --name "fw-hub" --query id -o tsv)
az monitor diagnostic-settings list --resource "$FW_ID" -o table
```

## Verification checklist

- [ ] The section 1 queries return no unattached public IP, no public IP on a virtual machine NIC
      and no internet rule on a management or database port.
- [ ] An administrator can reach a test virtual machine through Bastion or an approved
      just-in-time request, and cannot reach it on its former public address.
- [ ] From outside Azure, a request to a protected storage account or key vault is refused; from
      inside, the name resolves to a private address.
- [ ] Threat intelligence and IDPS are in deny mode; a test request to a blocked category from a
      spoke virtual machine is denied and logged.
- [ ] `az network watcher show-next-hop` from a spoke virtual machine to an internet address
      returns the firewall as next hop.
- [ ] A virtual machine in one spoke cannot reach a virtual machine in another spoke without a
      firewall rule.
- [ ] Every virtual network that holds a public IP is linked to a DDoS protection plan, or each
      public IP has IP Protection.
- [ ] No site-to-site connection uses the default IPsec proposals.
- [ ] Flow logs exist for every workload virtual network, and firewall, Bastion and gateway logs
      arrive in the SIEM.

Microsoft cloud security benchmark: NS-1 (segmentation boundaries), NS-2 (secure cloud services
with network controls), NS-3 (firewall at the edge), NS-4 (IDS/IPS), NS-5 (DDoS protection), NS-9
(private connectivity), LT-4 (network logging), PA-2 (no standing access).

ATT&CK relevance: these controls limit **T1190** (exploit public-facing application), **T1133**
(external remote services), **T1021.001** and **T1021.004** (RDP and SSH), **T1110** (brute
force), **T1530** (data from cloud storage), **T1048** (exfiltration over alternative protocol)
and **T1498** (network denial of service).

## Related

- [Azure networking commands and log queries](../../platforms/azure/networking.md)
- [Azure virtual network security](../../fundamentals/cloud/azure-vnet-security.md)
- [Azure and Entra ID security baseline](cloud-azure-security-baseline.md)
- [Entra ID identity attack-surface hardening](entra-identity-attack-surface-hardening.md)
- [Azure NSG compliance audit](../assurance/azure-nsg-compliance.md)
- [External attack surface inventory](../assurance/external-attack-surface-inventory.md)
- [Perimeter firewall and internet edge hardening](perimeter-firewall-hardening.md)
- [SD-WAN hardening](sd-wan-hardening.md) · [VPN gateway hardening](vpn-gateway-hardening.md)
- [Restrict outbound traffic per service](per-service-egress-control.md)

## Sources

- [Microsoft cloud security benchmark — Network security](https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-network-security)
- [Microsoft Learn — Azure Resource Graph query language](https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/query-language)
- [Microsoft Learn — Azure Bastion configuration settings](https://learn.microsoft.com/en-us/azure/bastion/configuration-settings)
- [Microsoft Learn — Enable just-in-time access on VMs](https://learn.microsoft.com/en-us/azure/defender-for-cloud/enable-just-in-time-access)
- [Microsoft Learn — Dissociate a public IP address from a VM](https://learn.microsoft.com/en-us/azure/virtual-network/ip-services/remove-public-ip-address-vm)
- [Microsoft Learn — What is a private endpoint?](https://learn.microsoft.com/en-us/azure/private-link/private-endpoint-overview)
- [Microsoft Learn — Private endpoint DNS configuration](https://learn.microsoft.com/en-us/azure/private-link/private-endpoint-dns)
- [Microsoft Learn — Manage network policies for private endpoints](https://learn.microsoft.com/en-us/azure/private-link/disable-private-endpoint-network-policy)
- [Microsoft Learn — Azure Firewall threat intelligence-based filtering](https://learn.microsoft.com/en-us/azure/firewall/threat-intel)
- [Microsoft Learn — Azure Firewall Premium features](https://learn.microsoft.com/en-us/azure/firewall/premium-features)
- [Microsoft Learn — Azure Firewall DNS settings](https://learn.microsoft.com/en-us/azure/firewall/dns-settings)
- [Microsoft Learn — Azure Firewall forced tunnelling](https://learn.microsoft.com/en-us/azure/firewall/forced-tunneling)
- [Microsoft Learn — Azure Firewall Manager policy overview](https://learn.microsoft.com/en-us/azure/firewall-manager/policy-overview)
- [Microsoft Learn — Virtual network traffic routing](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview)
- [Microsoft Learn — Default outbound access in Azure](https://learn.microsoft.com/en-us/azure/virtual-network/ip-services/default-outbound-access)
- [Microsoft Learn — Security admin rules in Azure Virtual Network Manager](https://learn.microsoft.com/en-us/azure/virtual-network-manager/concept-security-admins)
- [Microsoft Learn — Azure DDoS Protection overview](https://learn.microsoft.com/en-us/azure/ddos-protection/ddos-protection-overview)
- [Microsoft Learn — Azure DDoS Protection tier comparison](https://learn.microsoft.com/en-us/azure/ddos-protection/ddos-protection-sku-comparison)
- [Microsoft Learn — Hub-spoke network topology in Azure](https://learn.microsoft.com/en-us/azure/architecture/networking/architecture/hub-spoke)
- [Microsoft Learn — Configure custom IPsec/IKE connection policies](https://learn.microsoft.com/en-us/azure/vpn-gateway/ipsec-ike-policy-howto)
- [Microsoft Learn — VPN Gateway cryptographic requirements](https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-about-compliance-crypto)
- [Microsoft Learn — ExpressRoute encryption](https://learn.microsoft.com/en-us/azure/expressroute/expressroute-about-encryption)
- [Microsoft Learn — Virtual network flow logs](https://learn.microsoft.com/en-us/azure/network-watcher/vnet-flow-logs-overview)
- [Microsoft Learn — NSG flow logs (retirement notice)](https://learn.microsoft.com/en-us/azure/network-watcher/nsg-flow-logs-overview)
