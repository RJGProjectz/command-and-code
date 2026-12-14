---
title: Harden the Entra ID Identity Attack Surface (Consent, App Credentials, PIM, Break-Glass, Guests, Devices, Authentication Methods)
type: workflow
platforms: [Entra ID, Azure, Microsoft 365]
languages: [PowerShell, KQL]
tasks: [Hardening, Assurance]
category: Workflow
security_domain: Identity
author: RJGProjectz
date_created: 2026-12-02
last_updated: 2026-12-02
tags: [entra-id, azure, identity, hardening, app-consent, admin-consent-workflow, service-principal, app-registration, pim, break-glass, emergency-access, guest-access, external-collaboration, device-registration, authentication-methods, passkeys, microsoft-graph]
aliases: [Entra hardening, Entra ID hardening, Azure AD hardening, user consent settings, admin consent workflow, illicit consent grant, app registration hygiene, service principal credentials, app management policy, Privileged Identity Management, PIM for Groups, break-glass account, emergency access account, guest user access restrictions, cross-tenant access settings, device join restrictions, device code flow, authentication methods policy, disable SMS MFA, phishing-resistant MFA]
difficulty: advanced
verified: true
last_verified: 2026-12-02
---

# Harden the Entra ID Identity Attack Surface (Consent, App Credentials, PIM, Break-Glass, Guests, Devices, Authentication Methods)
> **Created**: 2026-12-02T04:15:00Z
> **Last Modified**: 2026-12-02T04:15:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: VALIDATE BEFORE EXECUTION**
> Tenant-wide identity settings can lock out users, break application sign-in or remove your own
> administrative access. Check commands here are read-only; the `PATCH` examples change the whole
> tenant at once. Confirm two working break-glass accounts (section 4) before any change, change one
> setting at a time, and record the previous value so you can restore it. Commands were checked
> against Microsoft documentation, not run in a lab: confirm them in a test tenant first.

**Trigger:** you own or inherit an Entra ID tenant, the
[Azure / Entra ID posture audit](../assurance/azure-posture-audit.md) reports failures, or an
incident involved a consent grant, an application secret or an administrator account.

**Goal:** users cannot hand data to an unknown application, no application or administrator holds
more standing privilege than it needs, guests and devices are admitted on purpose, and every
sign-in method that can be phished or intercepted is on its way out.

Background: [Entra ID architecture](../../fundamentals/cloud/entra-id-fundamentals.md) and
[OAuth 2.0](../../fundamentals/identity/oauth2.md).

| # | Control | Stops | Posture audit check |
| :--- | :--- | :--- | :--- |
| 1 | User consent restricted, admin consent workflow on | Consent phishing (illicit consent grant) | AZ-ID-09 |
| 2 | App registrations and service principals: few secrets, known owners, no unneeded high-privilege permissions | Persistence and privilege escalation through application credentials | AZ-ID-08 |
| 3 | PIM: privileged roles and groups are eligible, not permanently active | Takeover of an account with standing privilege | AZ-ID-10, AZ-ID-12 to 15 |
| 4 | Two tested break-glass accounts | Tenant lockout; ad hoc exceptions made during an outage | — |
| 5 | Guest access and external collaboration limited | Directory enumeration and access through external accounts | AZ-ID-05, 06, 11 |
| 6 | Device join and registration restricted | Rogue device registration, device-code phishing | — |
| 7 | Authentication methods policy: phishing-resistant methods on, SMS and voice off | MFA interception, SIM swap, MFA fatigue | AZ-ID-03, 04 |
| 8 | Identity logs in the SIEM with alerts on the changes above | Undetected change to any of these controls | — |

Licences: control 3 (PIM, PIM for Groups) needs Entra ID P2 or Entra ID Governance. Access reviews
(controls 3 and 5) need Entra ID Governance; some capabilities work with P2. The Conditional Access
policies in controls 4, 6 and 7, the registration report in control 7, `signInActivity` in control 5
and cross-tenant trust settings need Entra ID P1.

## Connect (read-only)

The checks use the Microsoft Graph PowerShell SDK. The **Global Reader** role can read everything on
this page. The first use of each scope needs admin consent for the *Microsoft Graph Command Line
Tools* application.

```powershell
Connect-MgGraph -Scopes @(
    'Policy.Read.All', 'Application.Read.All', 'Directory.Read.All',
    'RoleManagement.Read.Directory', 'RoleManagementPolicy.Read.Directory',
    'AuditLog.Read.All', 'UserAuthenticationMethod.Read.All', 'Policy.Read.DeviceConfiguration'
)

# One object holds most tenant-wide user and guest defaults; sections 1, 2 and 5 read it.
$authz = Invoke-MgGraphRequest -Method GET -Uri '/v1.0/policies/authorizationPolicy' -OutputType PSObject
```

## 1. Restrict user consent and turn on the admin consent workflow

In a consent phishing attack the user signs in to the real Microsoft page and approves a malicious
application. The attacker receives tokens for the user's mail and files; MFA and a password reset
do not remove that access.

```powershell
$authz.defaultUserRolePermissions.permissionGrantPoliciesAssigned
```

| Value in the list | Meaning | Verdict |
| :--- | :--- | :--- |
| *(empty)* | User consent is off; every request goes to an administrator | Strictest |
| `ManagePermissionGrantsForSelf.microsoft-user-default-low` | Users may consent to permissions you classified as low impact, for apps from verified publishers or registered in this tenant | Acceptable |
| `ManagePermissionGrantsForSelf.microsoft-user-default-recommended` | Microsoft-managed setting; follows Microsoft's current recommendation | Acceptable; review when Microsoft changes it |
| `ManagePermissionGrantsForSelf.microsoft-user-default-allow-consent-apps` | Microsoft-managed policy that lets users consent to popular mail clients | Review |
| `ManagePermissionGrantsForSelf.microsoft-user-default-legacy` | Users may consent to any app for any permission that does not need admin consent | Fix |
| `ManagePermissionGrantsForOwnedResource.*` | Group and team owners may consent for the groups they own | Review; remove if unused |

With the low-impact option, also classify permissions under **Entra ID > Enterprise apps > Consent
and permissions > Permission classifications**: users can consent only to the permissions you
classified as low impact.

```powershell
# CHANGE. Needs Policy.ReadWrite.Authorization and the Privileged Role Administrator role.
# This replaces the whole list: include any ManagePermissionGrantsForOwnedResource.* entry you want to keep.
$body = @{
    defaultUserRolePermissions = @{
        permissionGrantPoliciesAssigned = @('ManagePermissionGrantsForSelf.microsoft-user-default-low')
    }
}
Invoke-MgGraphRequest -Method PATCH -Uri '/v1.0/policies/authorizationPolicy' -Body $body
```

Restricting consent without a request path sends users to shadow IT. Turn on the admin consent
workflow (**Entra ID > Enterprise apps > Consent and permissions > Admin consent settings**) and
name reviewers who will answer.

```powershell
Invoke-MgGraphRequest -Method GET -Uri '/v1.0/policies/adminConsentRequestPolicy' -OutputType PSObject |
    Select-Object isEnabled, notifyReviewers, remindersEnabled, requestDurationInDays, reviewers
```

Then review what was already granted. `AllPrincipals` means consent for the whole tenant;
`Principal` means one user.

```powershell
$riskyScope = 'Mail\.|MailboxSettings|Files\.|Sites\.|Notes\.|Contacts\.|Directory\.|EWS\.|full_access|user_impersonation'
$spName = @{}
Get-MgServicePrincipal -All -Property 'id,displayName' | ForEach-Object { $spName[$_.Id] = $_.DisplayName }

Get-MgOauth2PermissionGrant -All |
    Where-Object { $_.Scope -match $riskyScope } |
    Select-Object @{ n = 'App'; e = { $spName[$_.ClientId] } }, ConsentType, PrincipalId, Scope |
    Sort-Object App
```

For each row ask who uses the application and whether the publisher is known. Remove a grant with
`Remove-MgOauth2PermissionGrant`; if the application is malicious, also disable its service
principal and follow [account compromise response](../incident-response/account-compromise.md),
because tokens already issued stay valid until they expire or are revoked.

## 2. Application registrations and service principals

An application credential is a password with no MFA. Anyone who can add a secret to an application
can act with that application's permissions.

**Who can register applications.** `allowedToCreateApps` should be `false`; give the Application
Developer role to the people who need it.

```powershell
$authz.defaultUserRolePermissions | Select-Object allowedToCreateApps, allowedToCreateTenants, allowedToCreateSecurityGroups
```

**Credentials.** List every secret and certificate, on application objects and on service
principals. Attackers add credentials to existing service principals because few teams look there.

```powershell
$now = (Get-Date).ToUniversalTime()
$credentials = foreach ($app in (Get-MgApplication -All -Property 'id,appId,displayName,passwordCredentials,keyCredentials')) {
    foreach ($cred in $app.PasswordCredentials) {
        [pscustomobject]@{ App = $app.DisplayName; AppId = $app.AppId; Type = 'secret'
            Created = $cred.StartDateTime; Expires = $cred.EndDateTime; Expired = ($cred.EndDateTime -lt $now) }
    }
    foreach ($cred in $app.KeyCredentials) {
        [pscustomobject]@{ App = $app.DisplayName; AppId = $app.AppId; Type = 'certificate'
            Created = $cred.StartDateTime; Expires = $cred.EndDateTime; Expired = ($cred.EndDateTime -lt $now) }
    }
}
$credentials | Sort-Object Expires | Format-Table -AutoSize

# Credentials held directly on service principals. SAML single sign-on apps keep their signing
# certificate here, so apps with preferredSingleSignOnMode 'saml' are filtered out (older SAML apps
# can have a null mode and still appear); anything left needs an owner who can explain it.
Get-MgServicePrincipal -All -Property 'id,appId,displayName,preferredSingleSignOnMode,passwordCredentials,keyCredentials' |
    Where-Object { ($_.PasswordCredentials -or $_.KeyCredentials) -and $_.PreferredSingleSignOnMode -ne 'saml' } |
    Select-Object DisplayName, AppId,
        @{ n = 'Secrets'; e = { @($_.PasswordCredentials).Count } },
        @{ n = 'Certificates'; e = { @($_.KeyCredentials).Count } }
```

| Finding | Action |
| :--- | :--- |
| Secret with a lifetime over one year, or expired but still present | Rotate or remove |
| Workload runs in Azure | Replace the secret with a managed identity |
| Workload runs in GitHub Actions, Kubernetes or another cloud | Replace the secret with a federated identity credential (workload identity federation) |
| Secret still needed | Prefer a certificate; store it in a vault; set an owner and an expiry date |
| Application with no sign-in for 90 days | Disable the service principal, wait, then delete (see the *Remove unused applications* recommendation in the Entra admin center) |

An app management policy blocks new secrets or caps their lifetime for the whole tenant.

```powershell
Invoke-MgGraphRequest -Method GET -Uri '/v1.0/policies/defaultAppManagementPolicy' -OutputType PSObject |
    Select-Object isEnabled, applicationRestrictions | ConvertTo-Json -Depth 6
```

```powershell
# CHANGE. Needs Policy.ReadWrite.ApplicationConfiguration and the Application Administrator or
# Cloud Application Administrator role. Applies to apps created after the date given.
# passwordCredentials is sent as a whole collection: include any restriction already configured
# (read it with the GET above).
$policy = @{
    isEnabled = $true
    applicationRestrictions = @{
        passwordCredentials = @(
            @{ restrictionType = 'passwordLifetime'; state = 'enabled'; maxLifetime = 'P180D'
                restrictForAppsCreatedAfterDateTime = '2026-12-01T00:00:00Z' }
        )
    }
}
Invoke-MgGraphRequest -Method PATCH -Uri '/v1.0/policies/defaultAppManagementPolicy' -Body $policy
```

**High-privilege application permissions.** These Microsoft Graph application permissions let the
holder escalate towards Global Administrator, weaken tenant-wide controls, or read, change or send
data for every user. Each holder needs a written reason.

```powershell
$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'" -Property 'id,appRoles'
$roleValue = @{}
foreach ($role in $graph.AppRoles) { $roleValue[[string]$role.Id] = $role.Value }

$highPrivilege = @(
    'RoleManagement.ReadWrite.Directory', 'AppRoleAssignment.ReadWrite.All', 'Application.ReadWrite.All',
    'Directory.ReadWrite.All', 'User.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All',
    'UserAuthenticationMethod.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess',
    'Mail.ReadWrite', 'Mail.Send', 'Files.ReadWrite.All', 'Sites.FullControl.All'
)
Get-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $graph.Id -All |
    Select-Object PrincipalDisplayName, PrincipalId,
        @{ n = 'Permission'; e = { $roleValue[[string]$_.AppRoleId] } } |
    Where-Object { $_.Permission -in $highPrivilege } |
    Sort-Object Permission, PrincipalDisplayName
```

The first three permissions are the most dangerous. An application holding
`RoleManagement.ReadWrite.Directory` or `AppRoleAssignment.ReadWrite.All` can grant itself any
directory role or application permission. An application holding `Application.ReadWrite.All` can
add a credential to any other application and act with whatever that application was granted.
Exchange Online's `full_access_as_app` (on the *Office 365 Exchange Online* service principal) is
equivalent to reading every mailbox.

**Owners.** An owner can add a credential, so the owner of a privileged application holds that
privilege. For every application returned above, list owners
(`Get-MgApplicationOwner -ApplicationId <object-id>` and
`Get-MgServicePrincipalOwner -ServicePrincipalId <object-id>`) and remove standard user accounts
and guests. Also list service principals that hold directory roles (the *Type* column in section 3
shows them).

## 3. Privileged Identity Management for roles and groups

Standing privilege means a stolen session is an administrator session. With PIM an administrator
is *eligible* and activates the role for a few hours, with MFA, a reason and, for the top roles,
approval.

```powershell
$privilegedRole = @{}
Get-MgRoleManagementDirectoryRoleDefinition -All -Property 'id,displayName,isPrivileged' |
    Where-Object { $_.IsPrivileged } |
    ForEach-Object { $privilegedRole[$_.Id] = $_.DisplayName }

# Permanently active assignments on privileged roles. Expected: the break-glass accounts only.
$active = Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance -All -ExpandProperty principal
$active |
    Where-Object { $privilegedRole.ContainsKey($_.RoleDefinitionId) -and $_.AssignmentType -eq 'Assigned' -and -not $_.EndDateTime } |
    Select-Object @{ n = 'Role'; e = { $privilegedRole[$_.RoleDefinitionId] } },
        @{ n = 'Principal'; e = { $_.Principal.AdditionalProperties['displayName'] } },
        @{ n = 'Type'; e = { $_.Principal.AdditionalProperties['@odata.type'] } },
        DirectoryScopeId |
    Sort-Object Role

# Eligible assignments per privileged role (no output = PIM is licensed but not used for them)
Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance -All |
    Where-Object { $privilegedRole.ContainsKey($_.RoleDefinitionId) } |
    Group-Object RoleDefinitionId |
    Select-Object @{ n = 'Role'; e = { $privilegedRole[$_.Name] } }, Count
```

Activation settings for one role (Global Administrator shown; repeat for Privileged Role
Administrator, Security Administrator and the other roles marked privileged):

```powershell
$roleId = '62e90394-69f5-4237-9190-012177145e10'   # Global Administrator
$assignment = Get-MgPolicyRoleManagementPolicyAssignment `
    -Filter "scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '$roleId'" `
    -ExpandProperty 'policy($expand=rules)'
$assignment.Policy.Rules |
    Where-Object { $_.Id -in 'Enablement_EndUser_Assignment', 'Approval_EndUser_Assignment',
        'Expiration_EndUser_Assignment', 'AuthenticationContext_EndUser_Assignment', 'Expiration_Admin_Assignment' } |
    ForEach-Object { [pscustomobject]@{ Rule = $_.Id; Setting = ($_.AdditionalProperties | ConvertTo-Json -Depth 6 -Compress) } } |
    Format-List
```

| Rule ID | Setting to expect |
| :--- | :--- |
| `Enablement_EndUser_Assignment` | `enabledRules` contains `MultiFactorAuthentication` and `Justification` |
| `AuthenticationContext_EndUser_Assignment` | Stronger alternative to the MFA rule: `isEnabled` true with a Conditional Access authentication context that requires phishing-resistant MFA |
| `Approval_EndUser_Assignment` | `isApprovalRequired` true for Global Administrator and Privileged Role Administrator, with at least two approvers |
| `Expiration_EndUser_Assignment` | `maximumDuration` of `PT8H` or less |
| `Expiration_Admin_Assignment` | `isExpirationRequired` true, so nobody can be made permanently active by default |

Further rules for privileged access:

- Administrator accounts are cloud-only (not synchronized from on-premises AD) and separate from
  the person's mail account. A compromise of on-premises AD then stops at the cloud boundary.
- Keep fewer than five Global Administrators. Use narrower roles for daily work.
- Entra roles can only be assigned to **role-assignable groups**. Use the same kind of group,
  managed through PIM for Groups, for privileged Azure RBAC roles instead of an ordinary security
  group. Membership of an ordinary group can be changed by roles such as Groups Administrator,
  which makes that role a path to whatever the group holds.
- Run an access review of privileged roles on a schedule (quarterly is common).

```powershell
# Role-assignable groups; check each for eligible (not permanent) members in the PIM blade
Get-MgGroup -All -Filter 'isAssignableToRole eq true' -Property 'id,displayName' | Select-Object Id, DisplayName

# Privileged users synchronized from on-premises AD (expected: none)
$active |
    Where-Object { $privilegedRole.ContainsKey($_.RoleDefinitionId) -and $_.Principal.AdditionalProperties['@odata.type'] -eq '#microsoft.graph.user' } |
    Select-Object -ExpandProperty PrincipalId -Unique |
    ForEach-Object { Get-MgUser -UserId $_ -Property 'userPrincipalName,onPremisesSyncEnabled' } |
    Where-Object { $_.OnPremisesSyncEnabled } |
    Select-Object UserPrincipalName
```

CLI and KQL for PIM activity: [Azure identity and access](../../platforms/azure/identity-access.md).

## 4. Break-glass (emergency access) accounts

A Conditional Access mistake, a federation outage or an MFA service failure can lock every
administrator out. Two emergency accounts are the way back in.

| Requirement | Detail |
| :--- | :--- |
| Two accounts | Cloud-only, on the `*.onmicrosoft.com` domain, not federated, not synchronized, not tied to one person |
| Role | Global Administrator, permanently active (the one accepted exception to section 3) |
| Sign-in method | Phishing-resistant: a FIDO2 security key (passkey) or certificate-based authentication. Microsoft now requires MFA for sign-in to the Azure portal, the Entra admin center and other admin tools, so a password-only emergency account no longer works there |
| Independence | Use a method that does not depend on what the other administrators use: no phone belonging to an employee, no federation with the on-premises identity provider |
| Conditional Access | Both accounts are excluded (through a dedicated group) from every Conditional Access policy that blocks or restricts sign-in; report-only policies need no exclusion |
| Storage | Keys in separate safes at separate sites; access needs two people and is logged |
| Monitoring | An alert fires on **every** sign-in by either account |
| Testing | Sign in with each account at least every 90 days and after any change of administrator staff; confirm the alert fired |

```powershell
$breakGlass = @('<object-id-1>', '<object-id-2>')

foreach ($id in $breakGlass) {
    Get-MgUser -UserId $id -Property 'userPrincipalName,accountEnabled,onPremisesSyncEnabled,userType' |
        Select-Object UserPrincipalName, AccountEnabled, OnPremisesSyncEnabled, UserType
    Get-MgUserAuthenticationMethod -UserId $id | ForEach-Object { $_.AdditionalProperties['@odata.type'] }
}

# Enabled Conditional Access policies that do not exclude a break-glass account by user ID.
# An exclusion through a dedicated group is the recommended form: for those policies check
# ExcludeGroups by hand. Report-only and disabled policies are skipped.
foreach ($policy in (Get-MgIdentityConditionalAccessPolicy -All | Where-Object { $_.State -eq 'enabled' })) {
    $notExcluded = $breakGlass | Where-Object { $_ -notin $policy.Conditions.Users.ExcludeUsers }
    if ($notExcluded) {
        [pscustomobject]@{ Policy = $policy.DisplayName; State = $policy.State; NotExcluded = ($notExcluded -join ', ') }
    }
}
```

Alert rule in Log Analytics or Microsoft Sentinel (run every five minutes, highest severity):

```kusto
SigninLogs
| where UserId in ("<object-id-1>", "<object-id-2>")
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType, ConditionalAccessStatus
```

## 5. Guests and external collaboration

```powershell
$authz | Select-Object allowInvitesFrom, guestUserRoleId, allowedToSignUpEmailBasedSubscriptions,
    allowEmailVerifiedUsersToJoinOrganization
```

| Setting | Values | Target |
| :--- | :--- | :--- |
| `guestUserRoleId` | `a0b1b346-4d3e-4e8b-98f8-753987be4970` same as members; `10dae51f-b6af-4016-8d66-8c2a99b929b3` limited (default); `2af84b1e-32c8-42b7-82bc-daa82404023b` restricted | Restricted: a guest sees only its own directory object |
| `allowInvitesFrom` | `everyone` (default), `adminsGuestInvitersAndAllMembers`, `adminsAndGuestInviters`, `none` | `adminsAndGuestInviters` |
| Collaboration restrictions (portal: **External Identities > External collaboration settings**) | Any domain, deny list, allow list | Allow list of partner domains where the business can keep one |
| Guest self-service sign-up through user flows | Yes / No | No, unless an application needs it |

```powershell
# CHANGE. Needs Policy.ReadWrite.Authorization and the Privileged Role Administrator role.
$body = @{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b' }
Invoke-MgGraphRequest -Method PATCH -Uri '/v1.0/policies/authorizationPolicy' -Body $body
```

Cross-tenant access settings decide which external tenants can collaborate and whether you trust
their MFA and device claims.

```powershell
Invoke-MgGraphRequest -Method GET -Uri '/v1.0/policies/crossTenantAccessPolicy/default' -OutputType PSObject |
    Select-Object isServiceDefault, inboundTrust, b2bCollaborationInbound, b2bDirectConnectInbound |
    ConvertTo-Json -Depth 8

# Per-partner overrides
Get-MgPolicyCrossTenantAccessPolicyPartner -All | Select-Object TenantId, InboundTrust, IsServiceProvider
```

- Leave B2B direct connect blocked by default; open it per partner.
- Trust inbound MFA (`inboundTrust.isMfaAccepted`) only for named partner tenants, not in the
  default settings.
- Require MFA for guests in Conditional Access, block guests from the admin portals, and never
  assign a guest a privileged role (audit check AZ-ID-11).

Remove guests nobody uses:

```powershell
$cutoff = (Get-Date).ToUniversalTime().AddDays(-90)
Get-MgUser -All -Filter "userType eq 'Guest'" `
    -Property 'id,userPrincipalName,externalUserState,createdDateTime,signInActivity' |
    Where-Object {
        $_.ExternalUserState -eq 'PendingAcceptance' -or
        -not $_.SignInActivity.LastSignInDateTime -or
        $_.SignInActivity.LastSignInDateTime -lt $cutoff
    } |
    Select-Object UserPrincipalName, ExternalUserState, CreatedDateTime,
        @{ n = 'LastSignIn'; e = { $_.SignInActivity.LastSignInDateTime } }
```

A recurring access review of guests (Entra ID Governance) does this without a script. More guest
checks: [Azure external guest access audit](../assurance/azure-guest-access-audit.md).

## 6. Device join and registration

A device registered by an attacker gives them a device identity and a long-lived token that can
satisfy "known device" conditions. Device-code phishing ends the same way: the victim types a code
on a real Microsoft page and the attacker's session is signed in.

```powershell
Invoke-MgGraphRequest -Method GET -Uri '/v1.0/policies/deviceRegistrationPolicy' -OutputType PSObject |
    Select-Object userDeviceQuota, multiFactorAuthConfiguration, azureADJoin, azureADRegistration, localAdminPassword |
    ConvertTo-Json -Depth 6
```

| Setting (portal: **Devices > Device settings**) | Target |
| :--- | :--- |
| Users may join devices to Microsoft Entra | *Selected*: a group of people who enrol devices, not *All* |
| Users may register their devices | Decide on purpose; it is forced to *All* when Intune enrolment is configured |
| Maximum number of devices per user | Lower than the default of 50; set it to what one person needs |
| Require MFA to register or join devices | Leave *No* here and enforce it with a Conditional Access policy on the user action **Register or join devices** |
| Registering user is added as local administrator | *None* |
| Global Administrators as local administrators on joined devices (`azureADJoin.localAdmins.enableGlobalAdmins`, default true) | Off; manage local administrators with Windows LAPS (`localAdminPassword.isEnabled` true) |

Add two Conditional Access policies:

1. User action **Register or join devices**: require MFA.
2. Condition **Authentication flows**: block *device code flow* for everyone except documented
   exceptions (meeting-room devices, some CLI uses on headless hosts). Block *authentication
   transfer* too unless you need it.

```powershell
# Policies that use the authentication-flows condition (none listed = device code flow is not blocked).
# Invoke-MgGraphRequest returns one page: in a tenant with many policies, follow '@odata.nextLink'.
(Invoke-MgGraphRequest -Method GET -Uri '/v1.0/identity/conditionalAccess/policies' -OutputType PSObject).value |
    Where-Object { $_.conditions.authenticationFlows.transferMethods } |
    Select-Object displayName, state, @{ n = 'Flows'; e = { $_.conditions.authenticationFlows.transferMethods } },
        @{ n = 'Control'; e = { $_.grantControls.builtInControls -join ',' } }

# Devices with no sign-in for 90 days: disable first, delete after a waiting period
$cutoff = (Get-Date).ToUniversalTime().AddDays(-90)
Get-MgDevice -All -Property 'id,displayName,operatingSystem,trustType,accountEnabled,approximateLastSignInDateTime' |
    Where-Object { $_.ApproximateLastSignInDateTime -and $_.ApproximateLastSignInDateTime -lt $cutoff } |
    Select-Object DisplayName, OperatingSystem, TrustType, AccountEnabled, ApproximateLastSignInDateTime |
    Sort-Object ApproximateLastSignInDateTime
```

Check BitLocker recovery keys are backed up before you delete a Windows device object, and do not
delete devices managed by Intune or Autopilot from Entra ID alone.

## 7. Authentication methods policy

```powershell
$methods = Invoke-MgGraphRequest -Method GET -Uri '/v1.0/policies/authenticationMethodsPolicy' -OutputType PSObject
$methods.policyMigrationState                      # target: migrationComplete
$methods.authenticationMethodConfigurations | Select-Object id, state
$methods.registrationEnforcement.authenticationMethodsRegistrationCampaign | Select-Object state, snoozeDurationInDays
```

`policyMigrationState` should read `migrationComplete`: since September 30, 2025 authentication
methods can no longer be managed in the legacy MFA and SSPR policies (security questions
excepted), and methods left enabled only in the old places are easy to miss.

| Method (`id`) | Target state |
| :--- | :--- |
| `Fido2` (passkeys, including passkeys in Microsoft Authenticator) | Enabled for all users; required for administrators through a Conditional Access authentication strength |
| `MicrosoftAuthenticator` | Enabled; number matching is always on; turn on application name and location in the notification |
| `TemporaryAccessPass` | Enabled, one-time use, short lifetime: the way to register a passkey without falling back to a weaker method |
| `X509Certificate` | Enabled only if you run certificate-based authentication |
| `SoftwareOath`, `HardwareOath` | Allowed as a fallback; not phishing-resistant |
| `Sms`, `Voice` | Disabled, or limited to a group that shrinks to zero |
| `Email` (one-time passcode) | Password reset and guest sign-in only |

Also in the policy settings: confirm **system-preferred authentication** is *Microsoft managed* or
*Enabled* (not *Disabled*) so the strongest registered method is offered first, and turn on
**Report suspicious activity** so a user who gets an unexpected prompt can flag it.

Find who would be affected before you disable a method, and which administrators still lack a
phishing-resistant method:

```powershell
# The methodsRegistered value strings are not enumerated in the Graph documentation:
# compare the two filters below with your own tenant's output before you trust an empty result.
$details = Get-MgReportAuthenticationMethodUserRegistrationDetail -All

# Users whose only MFA method is a phone
$details | Where-Object { $_.IsMfaCapable -and -not ($_.MethodsRegistered | Where-Object { $_ -notin 'mobilePhone', 'alternateMobilePhone', 'officePhone', 'email', 'securityQuestion' }) } |
    Select-Object UserPrincipalName, @{ n = 'Methods'; e = { $_.MethodsRegistered -join ',' } }

# Administrators without a phishing-resistant method
$resistant = 'passKey|fido2|windowsHelloForBusiness|x509CertificateMultiFactor|macOsSecureEnclaveKey'
$details | Where-Object { $_.IsAdmin -and -not (($_.MethodsRegistered -join ',') -match $resistant) } |
    Select-Object UserPrincipalName, @{ n = 'Methods'; e = { $_.MethodsRegistered -join ',' } }
```

```powershell
# CHANGE. Needs Policy.ReadWrite.AuthenticationMethod and the Authentication Policy Administrator role.
$body = @{ '@odata.type' = '#microsoft.graph.smsAuthenticationMethodConfiguration'; state = 'disabled' }
Invoke-MgGraphRequest -Method PATCH `
    -Uri '/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/sms' -Body $body
```

Conditional Access completes the picture:

- Administrators: grant control **Require authentication strength: Phishing-resistant MFA**.
- User action **Register security information**: require a Temporary Access Pass, a compliant
  device or a trusted location, so a stolen password alone cannot enrol the attacker's
  authenticator.
- Legacy authentication blocked for everyone (audit check AZ-ID-04); see
  [Conditional Access](../../platforms/microsoft-365/conditional-access.md).

## 8. Log and alert on changes

In **Entra ID > Monitoring & health > Diagnostic settings**, send `AuditLogs`, `SignInLogs`,
`NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs` and `ManagedIdentitySignInLogs` to the
Log Analytics workspace behind your SIEM. Then alert on the operations that undo this page:

```kusto
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName in~ (
    "Consent to application",
    "Add delegated permission grant",
    "Add app role assignment to service principal",
    "Add service principal credentials",
    "Add owner to application",
    "Add owner to service principal",
    "Add member to role",
    "Update authorization policy",
    "Authentication Methods Policy Update",
    "Add Conditional Access policy",
    "Update Conditional Access policy",
    "Delete Conditional Access policy")
    or OperationName has "Certificates and secrets management"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| extend Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, Target, Result
| order by TimeGenerated desc
```

Ready-made rules and hunts: [Sigma cloud identity rules](../../detection/sigma/cloud-identity-rules.md),
[KQL logon and identity anomalies](../../detection/kql/logon-identity.md) and
[cloud identity persistence hunting](../threat-hunting/cloud-identity-persistence-hunting.md).

## Verification checklist

- [ ] A standard test user who opens an unverified multitenant application gets the *request
      approval* screen, and the request reaches a reviewer.
- [ ] No row in the section 1 grant review lacks a known owner and purpose.
- [ ] Every application holding a permission from the section 2 list has a written reason, no
      standard-user or guest owner, and no secret older than your rotation period.
- [ ] The only permanently active privileged role assignments belong to the break-glass accounts.
- [ ] Global Administrator activation asks for MFA, a reason and approval, and lasts eight hours
      or less.
- [ ] Both break-glass accounts signed in successfully within the last 90 days and each sign-in
      raised an alert.
- [ ] `guestUserRoleId` is the restricted value; a guest test account cannot list other users.
- [ ] A device-code sign-in from an account outside the exception group is blocked.
- [ ] `Sms` and `Voice` are disabled or scoped to a named exception group; every administrator has
      a phishing-resistant method.
- [ ] A test change (add and remove a secret on a test application) appears in the SIEM and raises
      the alert.
- [ ] The [posture audit](../assurance/azure-posture-audit.md) passes AZ-ID-03 to AZ-ID-15.

Microsoft cloud security benchmark mapping: IM-3 (application identities), IM-6 (strong
authentication), IM-7 (conditional access), PA-1 (limit privileged users), PA-2 (no standing
access), PA-3 (identity lifecycle), PA-4 (access reviews), PA-5 (emergency access), PA-7 (least
privilege).

ATT&CK relevance: these controls limit **T1528** (steal application access token, through consent
phishing), **T1098.001** (additional cloud credentials), **T1098.003** (additional cloud roles),
**T1098.005** (device registration), **T1078.004** (valid cloud accounts), **T1136.003** (create
cloud account) and **T1621** (MFA request generation).

## Related

- [Azure / Entra ID identity posture audit](../assurance/azure-posture-audit.md)
- [Azure and Entra ID security baseline](cloud-azure-security-baseline.md)
- [CISA SCuBA Microsoft 365 and Azure baseline compliance](../assurance/cisa-scuba-compliance.md)
- [Azure identity and access (RBAC, PIM, managed identities)](../../platforms/azure/identity-access.md)
- [Entra ID commands](../../platforms/microsoft-365/entra.md)
- [Conditional Access](../../platforms/microsoft-365/conditional-access.md)
- [Authentication, MFA and SSO](../../fundamentals/concepts/authentication-mfa-sso.md)
- [Identity and directory query cookbook](../../references/identity-directory-query-cookbook.md)
- [Windows LAPS and admin tiering](windows-laps-admin-tiering.md)

## Sources

- [Microsoft Learn — Configure how users consent to applications](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent)
- [Microsoft Learn — Configure the admin consent workflow](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-admin-consent-workflow)
- [Microsoft Learn — Detect and remediate illicit consent grants](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants)
- [Microsoft Graph — authorizationPolicy resource](https://learn.microsoft.com/en-us/graph/api/resources/authorizationpolicy)
- [Microsoft Graph — tenantAppManagementPolicy resource](https://learn.microsoft.com/en-us/graph/api/resources/tenantappmanagementpolicy)
- [Microsoft Learn — Security best practices for application properties](https://learn.microsoft.com/en-us/entra/identity-platform/security-best-practices-for-app-registration)
- [Microsoft Learn — Workload identity federation](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation)
- [Microsoft Learn — Best practices for Microsoft Entra roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices)
- [Microsoft Learn — Configure Microsoft Entra role settings in PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings)
- [Microsoft Graph — Rules in PIM role management policies](https://learn.microsoft.com/en-us/graph/identity-governance-pim-rules-overview)
- [Microsoft Learn — PIM for Groups](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/concept-pim-for-groups)
- [Microsoft Learn — Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access)
- [Microsoft Learn — Mandatory multifactor authentication for Azure and admin portals](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-mandatory-multifactor-authentication)
- [Microsoft Learn — Configure external collaboration settings](https://learn.microsoft.com/en-us/entra/external-id/external-collaboration-settings-configure)
- [Microsoft Learn — Cross-tenant access overview](https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-overview)
- [Microsoft Learn — Manage device identities (device settings)](https://learn.microsoft.com/en-us/entra/identity/devices/manage-device-identities)
- [Microsoft Graph — deviceRegistrationPolicy resource](https://learn.microsoft.com/en-us/graph/api/resources/deviceregistrationpolicy)
- [Microsoft Learn — Block authentication flows with Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows)
- [Microsoft Learn — Manage authentication methods](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods-manage)
- [Microsoft Learn — Migrate to the authentication methods policy](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-methods-manage)
- [Microsoft Learn — Conditional Access authentication strength](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths)
- [Microsoft Graph — userRegistrationDetails resource](https://learn.microsoft.com/en-us/graph/api/resources/userregistrationdetails)
- [Microsoft Learn — Security operations for applications](https://learn.microsoft.com/en-us/entra/architecture/security-operations-applications)
- [Microsoft Learn — Microsoft cloud security benchmark: Identity management](https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-identity-management) · [Privileged access](https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-privileged-access)
