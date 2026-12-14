---
title: Post-Mortem Report Templates
type: reference
languages: [MITRE ATT&CK]
tasks: [Incident Response, Governance]
category: Reference
security_domain: Governance
author: RJGProjectz
date_created: 2026-12-13
last_updated: 2026-12-13
tags: [incident-response, post-mortem, template, report, impact-assessment, lessons-learned, action-plan, evidence-register, ioc, raci, communications-log, llm, prompt]
aliases: [post-mortem report template, PMR template, incident report template, incident follow-up report template, initial impact assessment template, lessons learned meeting template, evidence register template, incident communications log template, short form incident report, LLM incident report prompt]
difficulty: intermediate
verified: true
last_verified: 2026-12-13
---

# Post-Mortem Report Templates
> **Created**: 2026-12-13T00:00:00Z
> **Last Modified**: 2026-12-13T00:00:00Z
> **Author**: RJGProjectz

Copy-ready skeletons for the [Incident Post-Mortem Report (PMR) Standard](post-mortem-report-standard.md).
Each placeholder in angle brackets points back to a section rule in the standard. Use the copy button on a
block, paste it into the case system or a Markdown file, and fill it in.

| Template | Use it when | Who fills it |
| --- | --- | --- |
| [Full report](#full-report) | Any incident above low severity, and any incident with data loss or external notice | Incident handler or IR lead |
| [Short-form report](#short-form-report-low-severity) | Low-severity incidents that reached containment | Incident handler |
| [Initial impact assessment](#initial-impact-assessment) | During the incident, as soon as scope is first known | IR lead |
| [Lessons-learned meeting notes](#lessons-learned-meeting-notes) | The meeting after recovery | Moderator who did not handle the incident |
| [LLM drafting prompt](#llm-drafting-prompt) | An LLM drafts the report from the case record | Analyst, with human sign-off |

!!! warning "Handle the filled-in report as sensitive"
    A completed report holds full indicator values, account names and impact details. Set the TLP marking and
    the distribution list in the header before you share it. Never paste secrets, passwords or keys into it.

**Placeholder rules.** Replace every `<...>`. If a value is not available, do not delete the field. Write
`MISSING: <item> — <who can supply it>`, `PENDING: <owner>, <review date>` or `UNKNOWN: <what would resolve it>`.

## Full report

The 11 sections and five appendices, in the required order and under the required headings.

```markdown
# Post-Mortem Report: <Incident ID>

## 1. Report Header
| Field | Value |
| --- | --- |
| Incident ID | INC<YYYYMMDD>-<NNN> |
| Date of Incident | <YYYY-MM-DD, first malicious event> |
| Report Prepared By | <team/role> |
| Criticality Level | <org scale> |
| Report Version and Date | v<N.N>, <YYYY-MM-DD> |
| Status | Draft / In review / Final |
| Classification | TLP:<level>; distribution: <list>; reason: <why this level> |
| Approved By | <accountable role> |

## 2. Executive Summary
<Paragraph 1: when, entry vector, what was reached or taken>

<Paragraph 2: progression in plain terms, no tool names>

<Paragraph 3: response (detection, containment, eradication) and current status>

<Paragraph 4: root causes in business terms; actions taken; strategic actions and funding requested>

## 3. Timeline of Events
Source timezone of converted logs: <timezone or "all sources UTC">

| Timestamp (UTC) | Host | Event | Action / Response | Evidence | ATT&CK |
| --- | --- | --- | --- | --- | --- |
| YYYY-MM-DDTHH:MM:SSZ | <HOST or -> | <one event> | <what the team did, if anything> | E-01 | T#### |

Inferred times: <each time marked ~ and how it was inferred>

<Summary timeline diagram of 5-10 key events + headline figure>

## 4. Final Impact Assessment
### Scope
Affected: <systems, services, accounts>
Confirmed not affected: <systems, services, accounts>

### Nature of the Threat
1. <strand, e.g. malware>
2. <strand, e.g. credential theft>

### Functional Impact
Initial: <None/Low/Medium/High> | Final: <None/Low/Medium/High> | Change: <reason>
Duration: <h> | Services: <list> | SLA breaches: <list>

### Informational Impact
Initial: <rating> | Final: <None/Privacy Breach/Proprietary Breach/Integrity Loss> | Change: <reason>
- Dataset <name>: <nature of the data> / <extent of compromise> / <value to the business>

### Recoverability
- <strand>: <Regular/Supplemented/Extended/Not Recoverable>, <what recovery took>

### Financial Impact
<ISO currency code and amount>: response hours <amount>, recovery <amount>, replacement <amount>, external services <amount>

### Long-Term Consequences
1. Brand and Reputation: <...>
2. Customer Trust and Loyalty: <...>
3. Regulatory and Compliance: <regulator, notification test applied, decision, date>
4. Financial Repercussions: <...>

## 5. Root Cause Analysis
### Initial Point of Compromise
<host, account, time, vector, evidence ID>

### Root Cause(s)
- RC-1: <control/process/architecture/decision>

### Subsequent Compromises
- <compromise, with host, account, time, evidence ID>
- Re-investigation (<search window>): <findings, or "nothing new">

### Security Gaps
- GAP-1: <failed/missing control> -> <fix>

### Cause Map
| Effect | Cause | Evidence | Mitigation | Root? |
| --- | --- | --- | --- | --- |
| <observed effect> | <why it happened; mark AND / OR> | <evidence ID> | <what would stop it> | Yes / No |

<Cause map diagram>

## 6. Tools, Techniques and Procedures
| Tool / Technique | Purpose | ATT&CK | Evidence |
| --- | --- | --- | --- |
| <name as observed> | <purpose in this attack> | T#### | E-## |

## 7. Contributory Factors
- <factor> -> <action started>

## 8. Lessons Learned
### Positive Takeaways
- <what went well>
- Training and exercises: <helped / fell short, and how>

### Areas for Improvement
Lesson 1: <one-sentence finding>
Action: ACT-01

### Question Coverage
Response process
1. Staff and management performance; procedures followed and adequate: <answer or "No finding">
2. Information needed sooner: <answer or "No finding">
3. Steps that inhibited recovery or evidence collection: <answer or "No finding">
4. What we would do differently: <answer or "No finding">
5. Information sharing with other organizations: <answer or "No finding">

Security capability
1. Precursors or indicators to watch for: <answer or "No finding">
2. Corrective actions that prevent recurrence: <answer or "No finding">
3. Tools or resources needed: <answer or "No finding">

## 9. Action Plan
| Action ID | Action | Addresses | Term | Owner | Due | Success Measure | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ACT-01 | <specific, verifiable action> | RC-1, GAP-1 | Short/Long | <role> | <YYYY-MM-DD> | <how completion and effect are verified> | Not started |

### Completed During Response
- <action>, <YYYY-MM-DDTHH:MM:SSZ>

## 10. Response Metrics
| Metric | From | To | Value |
| --- | --- | --- | --- |
| Attacker time to objective | <initial compromise row> | <objective reached row> | <min> |
| Time to detect | <initial compromise row> | <first alert or report row> | <min> |
| Time to respond | <first alert row> | <triage started row> | <min> |
| Time to contain | <first alert row> | <containment complete row> | <min/h> |
| Time to eradicate | <containment row> | <eradication verified row> | <h> |
| Time to recover | <containment row> | <services restored row> | <h> |
| Time to retrospective | <recovery row> | <lessons-learned meeting> | <days> |
| Downtime, <service> | <outage start> | <outage end> | <h> |
| Data lost | <data type> | - | <records or volume> |
| Cost | - | - | <ISO currency code and amount> |

Trend effect: <effect on monthly incident count, severity, response and recovery time, downtime, data lost>

## 11. Conclusion
<optional; gaps found and expected effect of the action plan; no new facts>

## Appendix A: Indicators of Compromise
| Type | Value | Context | First Seen (UTC) | Source |
| --- | --- | --- | --- | --- |
| <IP/domain/URL/hash/file/account> | <full value, not defanged> | <role in the attack> | YYYY-MM-DDTHH:MM:SSZ | E-## |

## Appendix B: Evidence Register
| ID | Description | Source | Collected (UTC) | Hash | Custodian |
| --- | --- | --- | --- | --- | --- |
| E-01 | <what it is> | <source system> | YYYY-MM-DDTHH:MM:SSZ | <SHA-256> | <role> |

## Appendix C: Initial Impact Assessment (as issued)
<paste unedited, with its issue time>

## Appendix D: Participants and RACI
| Process | <Role 1> | <Role 2> | <Role 3> | <Role 4> |
| --- | --- | --- | --- | --- |
| <e.g. Triage> | R | A | C | I |

## Appendix E: Communications and Notifications Log
| Timestamp (UTC) | Audience | Channel | Summary | Approved By | TLP |
| --- | --- | --- | --- | --- | --- |
| YYYY-MM-DDTHH:MM:SSZ | <internal/regulator/individuals/media> | <email/call/portal> | <message summary> | <role> | TLP:<level> |

## Self-check
<each checklist item: pass / fail>
MISSING: <list>
PENDING: <list>
CONFLICT: <list>
```

## Short-form report (low severity)

For low-severity incidents the standard requires only five sections: header, executive summary, timeline, root
cause and actions. The section numbers stay the same as in the full report, so tools still find each part.
Move to the full report if the incident involved data loss, an outage of a critical service or any external notice.

```markdown
# Post-Mortem Report (Short Form): <Incident ID>

## 1. Report Header
| Field | Value |
| --- | --- |
| Incident ID | INC<YYYYMMDD>-<NNN> |
| Date of Incident | <YYYY-MM-DD> |
| Report Prepared By | <team/role> |
| Criticality Level | <org scale: low> |
| Report Version and Date | v<N.N>, <YYYY-MM-DD> |
| Status | Draft / In review / Final |
| Classification | TLP:<level>; distribution: <list> |
| Approved By | <accountable role> |

## 2. Executive Summary
<What happened and when; how it was detected and contained; current status;
root cause in business terms and the fix. 150 words or fewer is fine here.>

## 3. Timeline of Events
| Timestamp (UTC) | Host | Event | Action / Response | Evidence | ATT&CK |
| --- | --- | --- | --- | --- | --- |
| YYYY-MM-DDTHH:MM:SSZ | <HOST or -> | <one event> | <action> | E-01 | T#### |

## 5. Root Cause Analysis
Initial Point of Compromise: <host, account, time, vector, evidence ID>
- RC-1: <control/process/architecture/decision>
- GAP-1: <failed/missing control> -> <fix>
- Re-investigation (<search window>): <findings, or "nothing new">

## 9. Action Plan
| Action ID | Action | Addresses | Term | Owner | Due | Success Measure | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ACT-01 | <specific action> | RC-1, GAP-1 | Short/Long | <role> | <YYYY-MM-DD> | <measure> | Not started |

## Appendix A: Indicators of Compromise
| Type | Value | Context | First Seen (UTC) | Source |
| --- | --- | --- | --- | --- |

## Appendix B: Evidence Register
| ID | Description | Source | Collected (UTC) | Hash | Custodian |
| --- | --- | --- | --- | --- | --- |
```

## Initial impact assessment

Issue this during the incident. The final report compares against it (section 4) and reproduces it unedited
(Appendix C). It uses the same elements and scales as the final assessment, so each rating can be compared
one to one. The field list is derived from section 4 of the standard.

```markdown
# Initial Impact Assessment: <Incident ID>

| Field | Value |
| --- | --- |
| Issued (UTC) | YYYY-MM-DDTHH:MM:SSZ |
| Issued By | <role> |
| Issued To | <audience> |
| Classification | TLP:<level> |
| Confidence | <High/Moderate/Low>; based on <evidence reviewed so far> |

## Scope
Affected so far: <systems, services, accounts>
Under investigation: <systems, services, accounts>
Confirmed not affected: <systems, services, accounts>

## Nature of the Threat
1. <strand>

## Functional Impact
Rating: <None/Low/Medium/High>
Services and users affected: <list> | Outage so far: <duration>

## Informational Impact
Rating: <None/Privacy Breach/Proprietary Breach/Integrity Loss>
- Dataset <name>: <nature> / <extent known so far>

## Recoverability
- <strand>: <Regular/Supplemented/Extended/Not Recoverable>, <basis>

## Immediate Actions
- <containment action taken or planned>, <time>

## Unknowns
- UNKNOWN: <item>; <what would resolve it>

## Next Update
<YYYY-MM-DDTHH:MM:SSZ or trigger>
```

## Lessons-learned meeting notes

The notes feed sections 7 and 8 of the report. A trained responder who did not handle the incident moderates.
Hold the meeting as soon as possible after recovery.

```markdown
# Lessons-Learned Meeting: <Incident ID>

| Field | Value |
| --- | --- |
| Date (UTC) | YYYY-MM-DDTHH:MM:SSZ |
| Recovery completed (UTC) | YYYY-MM-DDTHH:MM:SSZ |
| Moderator | <role; did not handle the incident> |
| Attendees | <roles: responders, service owners, management, business teams> |
| Ground rule | Blameless: we discuss controls and processes, not individuals |

## Timeline walk-through
<agreed corrections to the timeline; what information arrived when>

## Response process
1. How well did staff and management perform? Were procedures followed and adequate?
   <answer or "No finding">
2. What information was needed sooner?
   <answer or "No finding">
3. Did any step inhibit recovery or evidence collection?
   <answer or "No finding">
4. What would we do differently next time?
   <answer or "No finding">
5. How could information sharing with other organizations improve?
   <answer or "No finding">

## Security capability
1. Which precursors or indicators should we watch for?
   <answer or "No finding">
2. Which corrective actions prevent recurrence?
   <answer or "No finding">
3. Which tools or resources are needed to detect, analyze and mitigate?
   <answer or "No finding">

## Positive takeaways
- <what went well>
- Training and exercises: <helped / fell short, and how>

## Contributory factors
- <factor> -> <action started>

## Proposed actions
| Action | Addresses | Term | Proposed Owner (role) | Proposed Due |
| --- | --- | --- | --- | --- |
| <specific action> | <root cause, gap or lesson> | Short/Long | <role> | <YYYY-MM-DD> |

## Business input still needed
- PENDING: <legal/HR/communications/privacy item>; <owner>, <review date>
```

## LLM drafting prompt

Paste the standard and the case material between the tags. The model must follow the
[LLM generation contract](post-mortem-report-standard.md#llm-generation-contract). A human reviewer signs off
before release.

!!! warning "Check where the case record goes"
    A case record holds sensitive data. Send it only to a model your organization has approved for that data
    class. Remove passwords, keys and tokens from the inputs first.

```text
You are drafting an incident post-mortem report.
Follow the attached "IR Post-Mortem Report Standard" exactly: section order, field names,
conventions and the LLM generation contract. Use only the evidence provided below.
Mark gaps as MISSING, unverified claims as ASSESSED (confidence), and source contradictions
as CONFLICT. Write blamelessly. End with the Self-check block.

<standard> ...paste the standard... </standard>
<case_record> ...timeline, alerts, IOCs, evidence register... </case_record>
<initial_impact_assessment> ... </initial_impact_assessment>
<response_actions> ... </response_actions>
<lessons_learned_notes> ... </lessons_learned_notes>
<business_input> ... </business_input>
```

## Related

- [Incident Post-Mortem Report (PMR) Standard](post-mortem-report-standard.md)
- [Incident Post-Mortem Checklist](post-incident-checklist.md)
- [Post-Incident Activity and Lessons Learned](post-incident-lessons-learned.md)
- [Automated IoC Enrichment and Threat Intelligence Pipeline](../automation/automated-ioc-enrichment.md)

## External Resources & White Papers

- [NIST SP 800-61r2 — Computer Security Incident Handling Guide (withdrawn April 2025; source of the impact scales)](https://csrc.nist.gov/pubs/sp/800/61/r2/final)
- [FIRST — Traffic Light Protocol (TLP) 2.0](https://www.first.org/tlp/)
- [MITRE ATT&CK — Enterprise Matrix](https://attack.mitre.org/matrices/enterprise/)
