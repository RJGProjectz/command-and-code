---
title: Tasks
type: index
---

# Browse by Task

Start from what you are trying to accomplish. **Workflows** are ordered field procedures that link to the reference entries — they never duplicate the commands.

Everyday operations sit under [Foundations](../foundations/index.md); the blue-team lanes (harden & assure,
detect, respond) sit under [Defensive](../defensive/index.md). This page lists all of them.

## Operate

Run and fix systems.

<div class="grid cards" markdown>

-   :material-cog-outline:{ .lg } **[Administration](administration/index.md)**

    ---

    Accounts, services, firewall, Microsoft 365 and hypervisor administration.

-   :material-wrench-outline:{ .lg } **[Troubleshooting](troubleshooting/index.md)**

    ---

    Connectivity, failing services, reboots, policy and time problems.

-   :material-robot-outline:{ .lg } **[Automation](automation/index.md)**

    ---

    Scripting patterns, APIs and toolbox scripts.

</div>

## Harden & assure

Reduce the attack surface and prove the controls work.

<div class="grid cards" markdown>

-   :material-shield-lock-outline:{ .lg } **[Hardening](hardening/index.md)**

    ---

    Logging, auditing, firewall and SSH configuration.

-   :material-clipboard-check-outline:{ .lg } **[Assurance](assurance/index.md)**

    ---

    Read-only compliance checks: STIG, SCuBA, EDR health, sudoers, default-deny firewalls.

</div>

## Detect

Build detections, hunt and use threat intelligence.

<div class="grid cards" markdown>

-   :material-radar:{ .lg } **[Detection Engineering](detection-engineering/index.md)**

    ---

    KQL, SPL, S1QL and Sigma detection content.

-   :material-crosshairs-gps:{ .lg } **[Threat Hunting](threat-hunting/index.md)**

    ---

    Hypothesis-driven hunts such as lateral movement.

-   :material-earth:{ .lg } **[Threat Intelligence](threat-intelligence/index.md)**

    ---

    STIX/TAXII feeds, adversary emulation and IoC lifecycle scoring.

</div>

## Respond

Contain, investigate and preserve evidence.

<div class="grid cards" markdown>

-   :material-alarm-light-outline:{ .lg } **[Incident Response](incident-response/index.md)**

    ---

    Endpoint triage, suspicious PowerShell and processes, malware, account compromise.

-   :material-magnify:{ .lg } **[Investigation](investigation/index.md)**

    ---

    Services, scheduled tasks, registry persistence, failed authentication, network and outbound connections.

-   :material-fingerprint:{ .lg } **[Forensics](forensics/index.md)**

    ---

    Evidence preservation and artifacts.

</div>

## All workflows

<!-- cc:index type="workflow" -->
| Entry | Type | Platforms | Languages | Tasks |
| --- | --- | --- | --- | --- |
| [Account Compromise Investigation](incident-response/account-compromise.md) | Workflow | Entra ID, Exchange Online, Microsoft 365, Windows | PowerShell, KQL | Incident Response, Investigation |
| [Actions on Objectives & Reporting — Simulated Impact and Engagement Deliverables](../offensive/actions-on-objectives-reporting.md) | Workflow | Windows, Linux | — | Assessment |
| [Active Directory Account Lockout & Bad Password Troubleshooting](troubleshooting/account-lockout-troubleshooting.md) | Workflow | Windows, Windows Server, Active Directory | PowerShell, CMD, Windows CLI | Troubleshooting, Administration |
| [Active Directory Domain Services Administration](administration/active-directory-domain-management.md) | Workflow | Windows Server, Active Directory | PowerShell, CMD | Administration |
| [Administration — BitLocker Key Retrieval & Status Audit](administration/bitlocker-recovery.md) | Workflow | Windows, Active Directory | PowerShell, CMD | Administration, Troubleshooting |
| [Administration — Centralized Event Forwarding Pipeline (WEF & Rsyslog TLS)](administration/centralized-log-forwarding-wef-rsyslog.md) | Workflow | Windows Server, Windows, Linux | PowerShell, Bash | Administration, Detection Engineering, Hardening, Assurance |
| [Administration — Disk Space Capacity Audit & Reporting](administration/disk-space-audit.md) | Workflow | Windows Server, Windows | PowerShell, CMD | Administration, Troubleshooting |
| [Administration — Email Authentication Deployment (SPF, DKIM & DMARC)](administration/email-authentication-deployment.md) | Workflow | Linux, Microsoft 365 | Bash, PowerShell | Administration, Hardening, Investigation |
| [Administration — Group Policy Force Refresh & Diagnostic Audit](administration/group-policy-update.md) | Workflow | Windows, Active Directory | PowerShell, CMD | Administration, Troubleshooting |
| [Administration — Homelab Mock Transaction System Roadmap](administration/homelab-mock-transaction-system.md) | Workflow | Linux | Bash, Python, REST API | Administration, Hardening |
| [Administration — Remote Service Restart & Dependency Validation](administration/remote-service-restart.md) | Workflow | Windows Server, Windows | PowerShell, CMD | Administration, Troubleshooting |
| [Administration — Safe Temporary File Purging](administration/temp-file-cleanup.md) | Workflow | Windows Server, Windows | PowerShell, CMD | Administration, Troubleshooting |
| [Administration — SSH Key Generation, Deployment & Best Practices](administration/ssh-key-deployment.md) | Workflow | Linux, Windows, Windows Server | Bash, PowerShell | Administration, Hardening |
| [Administration — SSH Tunneling & Port Forwarding](administration/ssh-tunneling-port-forwarding.md) | Workflow | Linux, Windows | Bash | Administration |
| [Administration — Sysmon Enterprise Deployment & Telemetry Tuning](administration/sysmon-deployment-tuning.md) | Workflow | Windows, Windows Server, Linux | PowerShell, Bash | Administration, Detection Engineering, Threat Hunting |
| [Administration — TLS/SSL Certificate Deployment & Web Server Hardening](administration/tls-certificate-deployment.md) | Workflow | Linux, Windows, Windows Server | Bash, PowerShell | Administration, Hardening |
| [Administration — WireGuard Secure VPN Gateway & Client Deployment](administration/wireguard-vpn-deployment.md) | Workflow | Linux, Windows | Bash, PowerShell | Administration, Hardening, Troubleshooting |
| [Alert Tuning and False Positive Management](detection-engineering/alert-tuning-false-positive-management.md) | Workflow | Windows, Linux, Microsoft Defender, Splunk, SentinelOne | KQL, SPL, S1QL | Detection Engineering, Investigation, Incident Response |
| [Apache & PHP Web Server Hardening](hardening/apache-php-web-server-hardening.md) | Workflow | Linux | Bash, HTTP | Hardening, Assurance, Administration |
| [Assess a Web API for Endpoints, Authorization Flaws and Abuse](../offensive/web-api-assessment.md) | Workflow | Linux | Bash, HTTP | Assessment |
| [Assess a Wi-Fi Network's Posture — Survey, Encryption and Rogue-AP Awareness](../offensive/wifi-wireless-assessment.md) | Workflow | Linux | Bash | Assessment |
| [Assess an LLM Application for Prompt Injection and Abuse](../offensive/llm-application-assessment.md) | Workflow | Linux | Python, HTTP | Assessment |
| [Assess Credential Strength — Authorized Password Spraying and Offline Hash Cracking](../offensive/password-attacks-credential-cracking.md) | Workflow | Linux | Bash | Assessment |
| [Auditing Services, Share Mounts and Containers — Boot Order and the Common Failures](troubleshooting/services-shares-containers-boot-order.md) | Workflow | Linux, Proxmox | Bash | Troubleshooting, Administration, Assurance |
| [Automated Active Directory and Cloud Identity Containment](automation/automated-account-containment.md) | Workflow | Active Directory, Entra ID, Microsoft 365, Windows Server | PowerShell, REST API | Automation, Incident Response, Administration |
| [Automated IoC Enrichment and Threat Intelligence Pipeline](automation/automated-ioc-enrichment.md) | Workflow | Linux, Windows | PowerShell, Python, REST API | Automation, Incident Response, Investigation |
| [Azure / Entra ID Identity Posture Audit](assurance/azure-posture-audit.md) | Workflow | Azure, Entra ID | PowerShell | Assurance, Hardening, Administration |
| [Azure Cloud Infrastructure and Resource Administration](administration/cloud-azure-resource-management.md) | Workflow | Azure, Entra ID | PowerShell, Bash | Administration |
| [Backup and Recovery Operations](administration/backup-and-recovery.md) | Workflow | Hyper-V, VMware, Proxmox, Windows Server, Linux | PowerShell, Bash | Administration, Forensics |
| [Build and Monitor an External Attack Surface Inventory (Defender View)](assurance/external-attack-surface-inventory.md) | Workflow | Linux, Azure, AWS, GCP | Bash | Assurance, Hardening |
| [Certificate and PKI Management](administration/certificate-and-pki-management.md) | Workflow | Windows, Windows Server, Linux | PowerShell, Bash | Administration, Hardening |
| [CIS Hardening Lab Test (Before/After Diff and Run Checklist)](hardening/cis-hardening-lab-test.md) | Workflow | Windows, Linux | PowerShell, Bash | Hardening, Assurance |
| [CISA SCuBA Microsoft 365 and Azure Baseline Compliance](assurance/cisa-scuba-compliance.md) | Workflow | Microsoft 365, Azure, Entra ID | PowerShell | Assurance, Compliance, Hardening |
| [Container & Kubernetes Hardening](hardening/container-kubernetes-hardening.md) | Workflow | Linux | Bash | Hardening |
| [Credential Rotation After a Compromise](incident-response/credential-rotation-after-compromise.md) | Workflow | Active Directory, Windows Server, Linux, Entra ID, Azure | PowerShell, Bash, CMD | Incident Response, Administration |
| [Cyber Threat Intelligence — Adversary Emulation & ATT&CK Profiling](threat-intelligence/adversary-emulation-profiling.md) | Workflow | Windows, Linux, Microsoft Defender, Splunk | PowerShell, Bash, KQL, SPL | Threat Intelligence, Detection Engineering, Assurance |
| [Cyber Threat Intelligence — IoC Ingestion, Aging & Confidence Scoring](threat-intelligence/ioc-lifecycle-scoring.md) | Workflow | Windows, Linux, Microsoft Defender, Splunk | Python, PowerShell, Bash, KQL, SPL | Threat Intelligence, Detection Engineering, Investigation |
| [Cyber Threat Intelligence — STIX 2.1 & TAXII Feed Ingestion Pipeline](threat-intelligence/stix-taxii-pipeline.md) | Workflow | Windows, Linux, Microsoft Defender, Splunk | Python, PowerShell, Bash, KQL, SPL | Threat Intelligence, Detection Engineering, Threat Hunting |
| [Data Exfiltration Techniques — Awareness, Detection and Hardening](../offensive/data-exfiltration.md) | Workflow | Windows, Linux | — | Assessment, Detection Engineering, Incident Response |
| [Delegated Administration Without Full Admin (JEA, sudo, polkit)](administration/delegated-admin-jea-sudo-polkit.md) | Workflow | Windows, Windows Server, Linux | PowerShell, Bash | Administration, Hardening |
| [Deploy 802.1X and NAC on Wired and Wireless Networks (RADIUS, EAP-TLS, MAB, Monitor-to-Enforce Rollout)](hardening/802-1x-nac-deployment.md) | Workflow | Windows Server, Active Directory, Windows, Linux | PowerShell, CMD, Bash | Hardening, Administration, Investigation |
| [Deploy Windows LAPS and Admin Tiering (Tier 0/1/2)](hardening/windows-laps-admin-tiering.md) | Workflow | Windows, Windows Server | PowerShell | Hardening, Administration |
| [Detection Development Lifecycle (DDLC) and Testing](detection-engineering/detection-development-lifecycle.md) | Workflow | Windows, Linux, Microsoft Defender, Splunk, SentinelOne | KQL, SPL, S1QL, Sigma, PowerShell | Detection Engineering, Threat Hunting, Incident Response |
| [Detection-as-Code Pipeline (Version Control, CI Validation & Staged Deploy)](detection-engineering/detection-as-code-pipeline.md) | Workflow | Microsoft Defender, Splunk, SentinelOne, GitHub, Linux | Sigma, KQL, SPL, S1QL, Python, Bash | Detection Engineering, Automation, Assurance |
| [DNS Client Resolution and Troubleshooting](administration/dns-resolution-troubleshooting.md) | Workflow | Windows, Linux | PowerShell, CMD, Bash | Administration, Troubleshooting |
| [Effective Permissions and Access Review (Windows and Linux)](assurance/effective-permissions-access-review.md) | Workflow | Windows, Windows Server, Linux | PowerShell, CMD, Bash | Assurance, Hardening, Administration |
| [Encrypt Linux Disks with LUKS2 (TPM2, Clevis/Tang, Key Slots, Header Backup)](administration/linux-luks-disk-encryption.md) | Workflow | Linux | Bash | Administration, Hardening |
| [Endpoint Triage](incident-response/endpoint-triage.md) | Workflow | Windows, Linux | PowerShell, Bash | Incident Response, Forensics |
| [Enumerate a Linux Host and Identify Privilege-Escalation Paths](../offensive/linux-host-enumeration-privesc.md) | Workflow | Linux | Bash | Assessment |
| [Enumerate a Web Application for Technology, Versions and Weaknesses](../offensive/web-application-assessment.md) | Workflow | Linux | Bash | Assessment |
| [Enumerate a Windows Host and Identify Privilege-Escalation Paths](../offensive/windows-host-enumeration-privesc.md) | Workflow | Windows | PowerShell | Assessment |
| [Enumerate Active Directory for Users, Privileges and Attack Paths](../offensive/active-directory-enumeration.md) | Workflow | Active Directory, Windows | PowerShell, Bash | Assessment |
| [Enumerate an Internal Network and its Services](../offensive/network-infrastructure-enumeration.md) | Workflow | Linux | Bash | Assessment |
| [Enumerate Cloud Attack Surface across AWS, Azure and GCP](../offensive/cloud-attack-surface-enumeration.md) | Workflow | AWS, Azure, GCP | Bash, Python | Assessment |
| [Enumerate Container and Kubernetes Attack Surface — Exposed Runtimes, kubelet, API Server and RBAC](../offensive/container-kubernetes-attack-surface.md) | Workflow | Linux | Bash, Python | Assessment |
| [Eradication and Recovery](incident-response/eradication-and-recovery.md) | Workflow | Windows, Windows Server, Linux, Entra ID, Microsoft 365 | PowerShell, Bash | Incident Response, Administration, Hardening |
| [Failed Authentication Investigation](investigation/failed-authentication.md) | Workflow | Windows, Windows Server, Linux, Entra ID, Splunk | PowerShell, Bash, KQL, SPL | Investigation, Incident Response, Troubleshooting |
| [File Integrity Monitoring (AIDE, SACLs, Sysmon)](assurance/file-integrity-monitoring.md) | Workflow | Linux, Windows, Windows Server | Bash, PowerShell | Assurance, Detection Engineering |
| [Foothold, Command-and-Control & Defense Evasion — Awareness, Detection and Hardening](../offensive/foothold-command-control.md) | Workflow | Windows, Linux | — | Assessment |
| [Harden a Remote-Access VPN Gateway (IPsec/IKEv2 and SSL VPN)](hardening/vpn-gateway-hardening.md) | Workflow | Linux, Windows, Azure | Bash, PowerShell | Hardening, Assurance |
| [Harden an SD-WAN Deployment (Cisco, Fortinet, Palo Alto/Panorama, Azure Virtual WAN)](hardening/sd-wan-hardening.md) | Workflow | Azure | Bash | Hardening, Assurance |
| [Harden Switch Layer 2 — Port Security, DHCP Snooping, ARP Inspection, STP Guards and IPv6 First-Hop Security](hardening/switch-layer2-hardening.md) | Workflow | Linux | Bash | Hardening, Assurance |
| [Harden the Azure Network Attack Surface (Public IPs, Bastion and JIT, Private Endpoints, Azure Firewall, Routing, DDoS, Gateways, Flow Logs)](hardening/azure-network-hardening.md) | Workflow | Azure | Bash, KQL | Hardening, Assurance |
| [Harden the Entra ID Identity Attack Surface (Consent, App Credentials, PIM, Break-Glass, Guests, Devices, Authentication Methods)](hardening/entra-identity-attack-surface-hardening.md) | Workflow | Entra ID, Azure, Microsoft 365 | PowerShell, KQL | Hardening, Assurance |
| [Harden the Internet Edge — Perimeter Firewall Review, Anti-Spoofing, BGP and Exposure Self-Audit](hardening/perimeter-firewall-hardening.md) | Workflow | Linux | Bash | Hardening, Assurance |
| [Harden the Management Plane of Network Devices (AAA, SSH, SNMPv3, NTP, Logging, Config Backup)](hardening/network-device-management-plane-hardening.md) | Workflow | Linux | Bash | Hardening, Assurance, Administration |
| [Hardening — Active Directory Kerberos & LDAP Protocol Hardening](hardening/ad-kerberos-ldap-hardening.md) | Workflow | Windows Server, Active Directory | PowerShell | Hardening, Administration, Assurance |
| [Hardening — AppLocker & Application Control Phased Enterprise Rollout](hardening/applocker-deployment-rollout.md) | Workflow | Windows, Windows Server | PowerShell | Hardening, Administration, Assurance |
| [Host Firewall and Port Management](administration/firewall-port-management.md) | Workflow | Windows, Windows Server, Linux | PowerShell, CMD, Bash | Administration, Hardening |
| [Host Performance and System Resource Auditing](administration/performance-resource-auditing.md) | Workflow | Windows, Linux | PowerShell, Bash, Python | Administration, Troubleshooting |
| [Hunting Cloud Identity Persistence in Entra ID and Microsoft 365](threat-hunting/cloud-identity-persistence-hunting.md) | Workflow | Entra ID, Microsoft 365, Azure, Microsoft Defender, Splunk | PowerShell, KQL, SPL | Threat Hunting, Incident Response, Investigation |
| [Hunting Kerberoasting and AS-REP Roasting in Active Directory](threat-hunting/kerberoasting-asreproast-hunting.md) | Workflow | Active Directory, Windows, Windows Server, Splunk, Microsoft Defender | PowerShell, KQL, SPL | Threat Hunting, Investigation, Incident Response |
| [Hunting Living-off-the-Land Binaries and Scripts (LOLBins)](threat-hunting/lolbins-execution-hunting.md) | Workflow | Windows, Windows Server, Microsoft Defender, Splunk, SentinelOne | PowerShell, KQL, SPL, S1QL | Threat Hunting, Detection Engineering, Investigation |
| [Incident Post-Mortem Checklist](incident-response/post-incident-checklist.md) | Workflow | — | MITRE ATT&CK | Incident Response, Governance |
| [Incident Response — Automated Multi-Vector Containment Runbook](incident-response/automated-containment.md) | Workflow | Windows, Microsoft 365, Entra ID, Microsoft Defender, SentinelOne | PowerShell | Incident Response, Automation |
| [Investigation Playbook — Azure Resource Hijacking](incident-response/azure-resource-hijacking.md) | Workflow | Azure, Microsoft 365 | KQL, PowerShell | Incident Response, Investigation |
| [Investigation Playbook — Compromised Service Principal](incident-response/compromised-service-principal.md) | Workflow | Entra ID, Azure | KQL, PowerShell | Incident Response, Investigation |
| [Investigation Playbook — Phishing Email Triage](incident-response/phishing-email-triage.md) | Workflow | Microsoft 365, Exchange Online | PowerShell, KQL | Incident Response, Investigation |
| [Investigation Playbook — Ransomware Host Isolation](incident-response/ransomware-host-isolation.md) | Workflow | Windows, Windows Server, Linux | PowerShell, Bash | Incident Response |
| [Investigation Playbook — SMB Lateral Movement](incident-response/smb-lateral-movement.md) | Workflow | Windows, Windows Server | PowerShell, SPL | Incident Response, Threat Hunting |
| [Investigation Workflow — Compromised Host Forensics in Splunk](investigation/investigate-device-splunk.md) | Workflow | Splunk, Windows, Windows Server | SPL | Investigation, Forensics, Incident Response |
| [Investigation Workflow — Compromised User Identity Triage in Splunk](investigation/investigate-user-splunk.md) | Workflow | Splunk, Windows, Entra ID | SPL | Investigation, Incident Response |
| [Investigation Workflow — Suspicious IP Address Analysis in Splunk](investigation/investigate-ip-splunk.md) | Workflow | Splunk, Windows, Linux | SPL | Investigation, Threat Hunting |
| [Join Linux to Active Directory (realm, SSSD)](administration/linux-active-directory-join-sssd.md) | Workflow | Linux, Windows Server | Bash, PowerShell | Administration, Hardening |
| [Linux CIS Benchmark — Access Control, PAM & SSH Hardening](hardening/linux-cis-access-pam-ssh.md) | Workflow | Linux | Bash | Hardening, Assurance, Administration |
| [Linux CIS Benchmark — Comprehensive Auditd & Telemetry Baseline](hardening/linux-cis-auditd-logging.md) | Workflow | Linux | Bash | Hardening, Detection Engineering, Forensics |
| [Linux CIS Benchmark — Filesystem Integrity & Service Hardening](hardening/linux-cis-filesystem-services.md) | Workflow | Linux | Bash | Hardening, Assurance, Administration |
| [Linux Live Response and Forensic Artifact Extraction](forensics/linux-live-response-forensics.md) | Workflow | Linux | Bash, Python | Forensics, Incident Response, Investigation |
| [Linux Service Accounts with Least Privilege](administration/linux-service-accounts-least-privilege.md) | Workflow | Linux | Bash | Administration, Hardening |
| [Linux Service Failure Troubleshooting](troubleshooting/linux-service-failure.md) | Workflow | Linux | Bash | Troubleshooting, Administration |
| [Live Memory Acquisition and Volatility Analysis](forensics/memory-acquisition-analysis.md) | Workflow | Windows, Windows Server, Linux | PowerShell, Bash, Python | Forensics, Incident Response, Investigation |
| [Local User and Group Administration](administration/local-user-group-management.md) | Workflow | Windows, Windows Server, Linux | PowerShell, CMD, Bash | Administration |
| [Malware Triage](incident-response/malware-triage.md) | Workflow | Windows, Linux, Microsoft Defender | PowerShell, Bash, KQL | Incident Response, Forensics |
| [Map an Organization's Attack Surface with OSINT and Active Reconnaissance](../offensive/osint-active-recon.md) | Workflow | Linux | Bash | Assessment |
| [Microsoft Purview and Unified Audit Log (UAL) Investigation](../platforms/microsoft-365/audit-log-investigation.md) | Workflow | Microsoft 365, Entra ID, Exchange Online | PowerShell | Investigation, Incident Response, Forensics |
| [Network Adapter and IP Configuration](administration/network-adapter-ip-configuration.md) | Workflow | Windows, Windows Server, Linux | PowerShell, CMD, Bash | Administration |
| [Network and PCAP Forensics](forensics/network-pcap-forensics.md) | Workflow | Linux | Bash, Python | Forensics, Investigation, Incident Response |
| [Network Investigation](investigation/network-investigation.md) | Workflow | Windows, Linux, Microsoft Defender, Splunk, SentinelOne | PowerShell, Bash, KQL, SPL, S1QL | Investigation, Incident Response, Threat Hunting |
| [Network Services Management](administration/network-services-management.md) | Workflow | Windows, Windows Server, Linux | PowerShell, CMD, Bash | Administration, Troubleshooting |
| [NGINX Web Server Hardening](hardening/nginx-web-server-hardening.md) | Workflow | Linux | Bash, HTTP | Hardening, Assurance, Administration |
| [Package and Software Lifecycle Management](administration/package-software-management.md) | Workflow | Windows, Linux | PowerShell, Bash, CMD, Python | Administration |
| [Possible Lateral Movement](threat-hunting/lateral-movement.md) | Workflow | Windows, Windows Server, Microsoft Defender, Splunk | PowerShell, KQL, SPL | Threat Hunting, Incident Response, Investigation |
| [Post-Incident Activity and Lessons Learned](incident-response/post-incident-lessons-learned.md) | Workflow | Windows, Linux, Microsoft 365 | KQL | Incident Response, Detection Engineering, Hardening |
| [Posture Audit Lab - Bundle and Retrieve Reports Without WinRM](assurance/posture-audit-lab-test.md) | Workflow | Windows, Windows Server, Active Directory | PowerShell | Assurance, Hardening, Administration |
| [Privilege Escalation Techniques — Awareness, Detection and Hardening](../offensive/privilege-escalation.md) | Workflow | Windows, Linux, Active Directory | — | Assessment, Hardening, Detection Engineering |
| [Registry Persistence Investigation](investigation/registry-persistence.md) | Workflow | Windows, Microsoft Defender, SentinelOne | PowerShell, Windows CLI, KQL, S1QL | Investigation, Incident Response, Threat Hunting |
| [Restrict Outbound Traffic per Service (Windows Firewall, nftables, systemd)](hardening/per-service-egress-control.md) | Workflow | Windows, Windows Server, Linux | PowerShell, Bash | Hardening, Administration |
| [Run an Authorized Phishing Simulation — Measure Human and Technical Susceptibility](../offensive/phishing-social-engineering-ops.md) | Workflow | Linux | Bash | Assessment |
| [Run an SSH Certificate Authority (User and Host Certificates)](administration/ssh-certificate-authority.md) | Workflow | Linux, Windows, Windows Server | Bash, PowerShell | Administration, Hardening |
| [Scan Linux Host Posture with Lynis, OpenSCAP and osquery](assurance/linux-posture-scanners.md) | Workflow | Linux | Bash | Assurance, Hardening |
| [Scheduled Task and Cron Job Automation](administration/scheduled-jobs-task-scheduler.md) | Workflow | Windows, Windows Server, Linux | PowerShell, CMD, Bash | Administration, Automation |
| [Scheduled Task and Cron Persistence Review (Windows, Linux, macOS)](threat-hunting/scheduled-task-persistence-review.md) | Workflow | Windows, Windows Server, Linux, Microsoft Defender, Splunk | PowerShell, Windows CLI, Bash, KQL, SPL, MITRE ATT&CK | Threat Hunting, Investigation, Incident Response |
| [Scheduled Task Investigation](investigation/scheduled-task-investigation.md) | Workflow | Windows, Microsoft Defender, Splunk, SentinelOne | PowerShell, Windows CLI, KQL, SPL, S1QL | Investigation, Incident Response, Threat Hunting |
| [SSH Connection Timeouts, Session Freezes & Host Sleep Drops](troubleshooting/ssh-connection-timeout-troubleshooting.md) | Workflow | Linux, Windows | Bash, PowerShell | Troubleshooting, Administration |
| [Storage Partitioning, Formatting and Filesystem Mounting](administration/storage-partitioning-mounting.md) | Workflow | Windows, Windows Server, Linux | PowerShell, CMD, Bash | Administration |
| [Store Service Secrets & Keys on Linux](administration/linux-service-secrets-storage.md) | Workflow | Linux | Bash | Administration, Hardening |
| [Store Service Secrets & Keys on Windows](administration/windows-service-secrets-storage.md) | Workflow | Windows, Windows Server, Active Directory | PowerShell, CMD | Administration, Hardening |
| [Suspicious Outbound Connection](investigation/suspicious-outbound-connection.md) | Workflow | Windows, Linux, Microsoft Defender, Splunk | PowerShell, Bash, KQL, SPL | Investigation, Incident Response, Threat Hunting |
| [Suspicious PowerShell Investigation](incident-response/suspicious-powershell.md) | Workflow | Windows, Microsoft Defender, Splunk, SentinelOne | PowerShell, KQL, SPL, S1QL | Incident Response, Investigation |
| [Suspicious Process Investigation](incident-response/suspicious-process.md) | Workflow | Windows, Linux, Microsoft Defender | PowerShell, Bash, KQL | Incident Response, Investigation |
| [Suspicious Service Investigation](investigation/suspicious-service.md) | Workflow | Windows, Windows Server, Microsoft Defender, Splunk | PowerShell, Windows CLI, KQL, SPL | Investigation, Incident Response |
| [System Maintenance and Updates](administration/system-maintenance-updates.md) | Workflow | Windows, Windows Server, Linux | PowerShell, CMD, Bash | Administration, Automation |
| [Threat Hunting — Cloud Identity, OAuth Grants & Ephemeral Asset Anomalies](threat-hunting/cloud-infrastructure-ephemeral-asset-hunting.md) | Workflow | Entra ID, Microsoft 365, Azure, Microsoft Defender, Splunk | KQL, SPL, PowerShell | Threat Hunting, Incident Response, Investigation |
| [Threat Hunting — Cross-Platform Behavioral Telemetry (Windows & Linux)](threat-hunting/cross-platform-behavioral-hunting.md) | Workflow | Windows, Windows Server, Linux, Microsoft Defender, Splunk, SentinelOne | PowerShell, Bash, KQL, SPL, S1QL | Threat Hunting, Detection Engineering, Investigation |
| [Threat Hunting — Hypothesis-Driven Methodology & Hunt Lifecycle Framework](threat-hunting/hypothesis-driven-hunting-framework.md) | Workflow | Windows, Linux, Microsoft Defender, Splunk, SentinelOne | PowerShell, Bash, KQL, SPL, S1QL | Threat Hunting, Detection Engineering, Incident Response |
| [Threat Hunting — Hypothesis-Driven SIEM Hunting in Splunk](threat-hunting/splunk-threat-hunting.md) | Workflow | Splunk, Windows, Linux | SPL | Threat Hunting, Detection Engineering |
| [Threat Hunting — Statistical Baselining & Frequency Analysis (LFO)](threat-hunting/statistical-baselining-frequency-analysis.md) | Workflow | Windows, Linux, Microsoft Defender, Splunk, SentinelOne | KQL, SPL, S1QL, PowerShell, Bash | Threat Hunting, Detection Engineering, Investigation |
| [Troubleshooting — Emergency Disk Space Exhaustion & Inode Recovery](troubleshooting/disk-space-emergency.md) | Workflow | Windows, Windows Server, Linux | PowerShell, Bash | Troubleshooting, Administration |
| [Troubleshooting — High CPU Utilization & Runaway Processes](troubleshooting/high-cpu-troubleshooting.md) | Workflow | Windows, Windows Server, Linux | PowerShell, Bash | Troubleshooting, Administration |
| [Troubleshooting — TLS/SSL Handshake & Certificate Failures](troubleshooting/certificate-handshake-failure.md) | Workflow | Linux, Windows, Windows Server | Bash, PowerShell | Troubleshooting, Investigation |
| [User Lifecycle Management](administration/user-lifecycle-management.md) | Workflow | Windows, Windows Server, Entra ID, Microsoft 365 | PowerShell | Administration, Hardening |
| [VPN & Remote Access Tunnel Troubleshooting](troubleshooting/vpn-connectivity-troubleshooting.md) | Workflow | Windows, Linux | PowerShell, Bash, Windows CLI | Troubleshooting |
| [Windows Attack-Surface Reduction Checklist (Legacy Protocols, RDP, Services, PowerShell, LSA, VBS, NTLM)](hardening/windows-attack-surface-reduction-checklist.md) | Workflow | Windows, Windows Server | PowerShell, KQL | Hardening, Assurance |
| [Windows CIS Benchmark — Advanced Audit Policy Baseline](hardening/windows-cis-advanced-audit-policy.md) | Workflow | Windows, Windows Server, Active Directory | PowerShell, CMD | Hardening, Detection Engineering, Assurance |
| [Windows CIS Benchmark — Attack Surface Reduction (ASR) & Credential Guard](hardening/windows-cis-attack-surface-reduction.md) | Workflow | Windows, Windows Server | PowerShell, CMD | Hardening, Assurance, Administration |
| [Windows CIS Benchmark — User Rights Assignment & Account Policies](hardening/windows-cis-user-rights-assignment.md) | Workflow | Windows, Windows Server, Active Directory | PowerShell, CMD | Hardening, Assurance, Administration |
| [Windows Connectivity Troubleshooting](troubleshooting/windows-connectivity.md) | Workflow | Windows, Windows Server | PowerShell, Windows CLI | Troubleshooting |
| [Windows Service Accounts with Least Privilege](administration/windows-service-accounts-least-privilege.md) | Workflow | Windows, Windows Server, Active Directory | PowerShell, CMD | Administration, Hardening |

<!-- /cc:index -->
