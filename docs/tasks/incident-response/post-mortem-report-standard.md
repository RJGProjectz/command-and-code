---
title: Incident Post-Mortem Report (PMR) Standard
type: reference
languages: [MITRE ATT&CK]
tasks: [Incident Response, Governance]
category: Reference
security_domain: Governance
author: RJGProjectz
date_created: 2026-12-13
last_updated: 2026-12-13
tags: [incident-response, post-mortem, post-incident, report, standard, root-cause, cause-mapping, five-whys, impact-assessment, lessons-learned, action-plan, metrics, blameless, nist-800-61, mitre-attack, tlp, llm]
aliases: [post-mortem report standard, PMR standard, incident follow-up report, incident report standard, post-incident report, after action report standard, root cause analysis report, final impact assessment, blameless post-mortem, how to write an incident report, LLM incident report rules]
difficulty: intermediate
verified: true
last_verified: 2026-12-13
---

# Incident Post-Mortem Report (PMR) Standard
> **Created**: 2026-12-13T00:00:00Z
> **Last Modified**: 2026-12-13T00:00:00Z
> **Author**: RJGProjectz

Every incident post-mortem report (PMR) follows this standard. Any analyst or LLM given the same evidence then
produces a report with the same structure, the same fields and the same quality bar.

- **Write a report:** copy a skeleton from [Post-Mortem Report Templates](post-mortem-report-templates.md).
- **Run the process and the review:** use the [Incident Post-Mortem Checklist](post-incident-checklist.md).
- **Where this fits:** it is the written output of [Post-Incident Activity and Lessons Learned](post-incident-lessons-learned.md).

!!! note "What was checked"
    The impact scales and the lessons-learned questions were checked against NIST SP 800-61r2 (Tables 3-2 to 3-4
    and §3.4.1) on 2026-12-13, and the TLP labels against FIRST TLP 2.0. The rest is a process standard. Adapt severity scales, roles and notification rules to your organization.

## About this standard

| Item | Definition |
| --- | --- |
| Applies to | Every security incident that reached containment, whatever its severity. Low-severity incidents may use the short form: header, executive summary, timeline, root cause, actions. |
| Lifecycle stage | Post-Incident Activity (NIST SP 800-61r2 §3.4), written once response is complete and services and data are recovered. NIST calls it the follow-up report. |
| Authors | Incident handlers, the IR lead, or an LLM agent working from the case record |
| Readers | Executives, the CISO, the CIO, control owners, audit, and regulators where required |
| Inputs | The case record (timeline, alerts, IOCs, evidence), the initial impact assessment, the actions taken, lessons-learned meeting notes, and input from the business |

**Normative terms.** MUST means required. SHOULD means expected unless a reason is recorded. MAY means optional.
A rule marked *Added* tightens or extends the source material.

**Source.** The structure follows the post-mortem reporting module of the OffSec IR-200 course and its lab
scenario. The impact scales come from NIST SP 800-61r2. NIST withdrew r2 in April 2025 and replaced it with
Rev. 3, which no longer carries these tables. The scales stay in use here because they are short and widely
understood.

## Core principles

A report MUST meet all nine principles. Every later rule applies one of them.

| ID | Principle | What it requires |
| --- | --- | --- |
| P1 | Blameless, accountable | Name attack types and failed controls, never culprits. Classify the incident by its type ("phishing attack"), never as "human error". Accountability goes to roles through the RACI, not to individuals as fault. |
| P2 | Evidence-backed | Every factual claim traces to an evidence item: a log, alert, artifact, interview or record. Anything unverified is labelled as an assessment with a confidence level. |
| P3 | Root causes, not symptoms | Trace back past the trigger to the controls, processes and decisions that allowed the incident. Expect more than one root cause. Fix the whole class of incident, not one host. |
| P4 | Business-connected | Translate technical impact into services, data, money, regulatory exposure and reputation. |
| P5 | Final, not initial | Restate the initial impact assessment as final, and explain every rating that changed. |
| P6 | Actionable | Every lesson leads to a specific action with an accountable owner, a due date and a success measure. |
| P7 | Internally consistent (*Added*) | Hosts, accounts, counts, times, ratings and recovery steps MUST match across all sections. A report that says a host was reimaged in one section and not reimaged in another fails review. |
| P8 | Timely | Hold the lessons-learned meeting as soon as possible after recovery; NIST says within several days. A trained responder who did not handle the incident moderates it. Track the time to retrospective. |
| P9 | Knowledge base | Each report feeds Preparation (playbooks, detections, training) and the trend metrics that justify security investment. |

## Required report structure

A report has 11 sections plus appendices, in this order and under these exact headings. Readers and tools then
find each part in the same place every time.

| # | Section heading | Status | Purpose |
| --- | --- | --- | --- |
| 1 | Report Header | MUST | Identify the incident and the report |
| 2 | Executive Summary | MUST | What happened, the response, root cause and fixes, in plain language |
| 3 | Timeline of Events | MUST | Chronological record of attack and response events |
| 4 | Final Impact Assessment | MUST | Final direct and long-term impact, compared with the initial assessment |
| 5 | Root Cause Analysis | MUST | Initial point of compromise, root causes, subsequent compromises, security gaps |
| 6 | Tools, Techniques and Procedures | MUST | Adversary methods, mapped to MITRE ATT&CK |
| 7 | Contributory Factors | MUST if any | Conditions that made the incident worse without causing it |
| 8 | Lessons Learned | MUST | What went well and what needs to improve |
| 9 | Action Plan | MUST | Short- and long-term actions with owners and dates. May fold into section 8 when there are only one or two simple actions. |
| 10 | Response Metrics | MUST (*Added*) | Per-incident measures and their contribution to trends |
| 11 | Conclusion | MAY | Closing summary when the executive summary does not already cover it. Adds no new facts. |
| A | Appendix A: Indicators of Compromise | MUST | Full, undefanged IOC table |
| B | Appendix B: Evidence Register | MUST (*Added*) | Each evidence item with ID, source, hash and custodian |
| C | Appendix C: Initial Impact Assessment | SHOULD | The assessment as issued during the incident, unedited |
| D | Appendix D: Participants and RACI | SHOULD | Who responded, in which role |
| E | Appendix E: Communications and Notifications Log | MUST if any external notice | Internal briefings, regulator and individual notifications, media |

## Section rules

Each section below lists its required fields and the rules that make it pass review.

### 1. Report Header

| Field | Rule |
| --- | --- |
| Incident ID | Unique ID from the case system, e.g. `INC20231018-001` (INC + date + sequence) |
| Date of Incident | Date the incident began (first malicious event), not the detection date |
| Report Prepared By | Team or role, e.g. "Cyber Security Team" |
| Criticality Level | The organization's severity scale (e.g. High/Medium/Low or P1–P5), aligned to business risk |
| Report Version and Date | *Added.* e.g. v1.0, 2026-12-13; increment on every reissue |
| Status | *Added.* Draft, In review or Final |
| Classification | *Added.* TLP marking (e.g. TLP:AMBER) and distribution list |
| Approved By | *Added.* Accountable owner (role) who signed off |

### 2. Executive Summary

- MUST be 150–300 words in four short paragraphs, readable by a non-technical executive.
- Paragraph 1: when it happened, the entry vector, and what the attacker reached or took.
- Paragraph 2: how the attacker progressed, in plain terms (persistence, credential theft, lateral movement), with no tool names.
- Paragraph 3: the response (detection, containment, eradication) and the current status.
- Paragraph 4: the root causes in business terms, actions already taken, and strategic actions or funding requested.
- MUST separate the trigger from the root cause, e.g. "While the trigger was an opened attachment, root cause analysis found weaknesses in …".
- MUST NOT introduce facts that appear nowhere else in the report.

### 3. Timeline of Events

| Column | Rule |
| --- | --- |
| Timestamp | ISO 8601 in UTC: `YYYY-MM-DDTHH:MM:SSZ` |
| Host | Asset name as in the inventory, or `-` for off-host events such as mail delivery |
| Event | One discrete event per row: what happened, stated factually |
| Action / Response | What the team did at that point, if anything |
| Evidence | Evidence ID from Appendix B (*Added*) |
| ATT&CK | Technique ID, for adversary events (*Added*) |

- MUST include response events as well as attack events: alerts fired, triage start, containment, impact assessment issued, key decisions, internal briefings, external notifications, recovery and closure.
- Inferred times MUST be marked `~` and explained, e.g. "delivery to CLIENT01 is inferred from the block on CLIENT02 at 08:04:39Z".
- SHOULD include a summary timeline diagram of 5–10 key events, captioned with the headline figure, e.g. "employee data accessed within 11 minutes of delivery".

### 4. Final Impact Assessment

Build from the initial impact assessment. For each element, give the initial rating, the final rating and the
reason for any change.

| Element | Required content | Scale |
| --- | --- | --- |
| Scope | Systems, services and accounts confirmed affected, plus those confirmed **not** affected | — |
| Nature of the threat | One numbered item per strand: malware, credential theft, data theft and so on | — |
| Functional impact | Effect on services and users, outage duration, SLA breaches | None, Low, Medium, High |
| Informational impact | Per dataset: nature of the data, extent of compromise, value to the business | None, Privacy Breach, Proprietary Breach, Integrity Loss |
| Recoverability | Per threat strand: what recovery took, and whether it ran in-house in a predictable time | Regular, Supplemented, Extended, Not Recoverable |
| Financial impact | Quantified direct costs (response hours, recovery, replacement, external services) in a stated currency | — |
| Long-term consequences | Four items: brand and reputation, customer trust and loyalty, regulatory and compliance, financial repercussions | — |

**Scales (NIST SP 800-61r2, Tables 3-2 to 3-4).**

| Scale | Rating | Meaning |
| --- | --- | --- |
| Functional | None | No effect on the ability to provide all services to all users |
| Functional | Low | Minimal effect: all critical services still delivered to all users, with lost efficiency |
| Functional | Medium | A critical service lost for a subset of users |
| Functional | High | Some critical services lost for all users |
| Informational | None | No information exfiltrated, changed, deleted or otherwise compromised |
| Informational | Privacy Breach | Sensitive personal information accessed or exfiltrated |
| Informational | Proprietary Breach | Proprietary information accessed or exfiltrated |
| Informational | Integrity Loss | Sensitive or proprietary information changed or deleted |
| Recoverability | Regular | Time to recovery is predictable with existing resources |
| Recoverability | Supplemented | Time to recovery is predictable with additional resources |
| Recoverability | Extended | Time to recovery is unpredictable; additional resources and outside help are needed |
| Recoverability | Not Recoverable | Recovery is not possible, e.g. sensitive data exfiltrated and published |

The informational ratings other than None are not mutually exclusive. A report may record more than one.

- Trace technical failures to business impact through the enterprise security architecture. A failed attribute (e.g. *private* on a file) maps up to the business process and value chain it supports.
- Long-term consequences come from consulting business teams (legal, HR, communications, privacy). If they are not yet known, write `PENDING: <owner>, <review date>`. Do not guess.
- Regulatory entries MUST name the regulator, the notification test applied, the decision and its date. Confirm with privacy and legal.

### 5. Root Cause Analysis

| Field | Rule |
| --- | --- |
| Initial Point of Compromise | The first event that gave the adversary a foothold, with host, account, time and evidence |
| Root Cause(s) | Fundamental weaknesses: a control, process, architecture or decision the organization owns. Never a person. |
| Subsequent Compromises | Every further compromise, including any found by post-incident re-investigation |
| Security Gaps | One line per failed or missing control, with the fix it needs |

- **Method:** cause mapping, which extends the Five Whys into cause–effect pairs. Start from the observed effect and ask why. For each cause, record the **evidence** that it occurred and the **mitigation** that would stop it. Continue until the cause is an organizational control, process or decision.
- A cause may have several upstream causes. Mark the relationship AND or OR when it is not obvious.
- MUST present the cause map as a table (Effect, Cause, Evidence, Mitigation, Root?) and SHOULD also present it as a diagram.
- MUST re-investigate before concluding: widen the SIEM search window around the initial compromise to catch missed activity. Record the result even when it is "nothing new".
- If the root cause sits outside the organization (supply chain), say so and name the dependency.

### 6. Tools, Techniques and Procedures

- One row per tool or technique: name, purpose in this attack, ATT&CK technique ID, and the evidence ID.
- Name tools exactly as observed (file name and hash in Appendix A).

→ [MITRE ATT&CK Matrix](../../references/mitre-attack-matrix.md)

### 7. Contributory Factors

- Conditions that made the incident worse or slower to stop, without being root causes: detection-to-response lag, users not reporting, missing playbooks.
- Write them blamelessly, and pair each with the action already started.

### 8. Lessons Learned

Answer both question sets. Record "No finding" rather than skipping a question.

| Set | Questions |
| --- | --- |
| Response process | 1. How well did staff and management perform? Were procedures followed and adequate? 2. What information was needed sooner? 3. Did any step inhibit recovery or evidence collection? 4. What would we do differently next time? 5. How could information sharing with other organizations improve? |
| Security capability | 1. Which precursors or indicators should we watch for? 2. Which corrective actions prevent recurrence? 3. Which tools or resources are needed to detect, analyze and mitigate? |

NIST's list has a ninth question, "exactly what happened, and at what times?". The timeline in section 3 answers it.

- MUST list Positive Takeaways and Areas for Improvement separately.
- MUST say whether pre-incident training or exercises helped or fell short.
- Format each lesson as `Lesson N:` with a one-sentence finding, followed by its `Action:` lines, which link to section 9.
- SHOULD overlay the timeline with when information arrived, to show what was needed sooner. Include a notification overlay when regulatory or public notice applied.

### 9. Action Plan

| Column | Rule |
| --- | --- |
| Action ID | `ACT-01` and up |
| Action | Specific and verifiable. "Alert on new scheduled tasks on workstations" passes; "Improve security" fails. |
| Addresses | Root cause, gap or lesson ID(s) |
| Term | Short (existing resources) or Long (needs investment or budget) |
| Owner | Accountable role, per the RACI |
| Due | Date |
| Success Measure | How completion and effect will be verified |
| Status | Not started, In progress, Done |

- Every root cause and every security gap MUST have at least one action. Every action MUST trace back to one of them.
- SHOULD list the actions already completed during the response, so the record is whole.

### 10. Response Metrics

Define every metric as "from event to event", using timeline rows, so the numbers can be audited.

| Metric | From | To |
| --- | --- | --- |
| Attacker time to objective | Initial compromise | Objective reached (e.g. data accessed) |
| Time to detect | Initial compromise | First alert or report |
| Time to respond | First alert | Triage started by a handler |
| Time to contain | First alert | Containment complete |
| Time to eradicate | Containment | Eradication verified |
| Time to recover | Containment | Services restored and cleared |
| Time to retrospective | Recovery | Lessons-learned meeting |
| Downtime | Start of outage, per service | End of outage |
| Data lost | Records or volume, by data type | — |
| Cost | Direct cost, in currency | — |

- Spell out every "time to" metric. Never use a bare "MTTR", which can mean respond, recover or retrospective.
- SHOULD state the effect on monthly trends: incident count, severity, response time, recovery time, downtime, complaints, data lost, affected services.

### 11. Conclusion

- One or two paragraphs: the gaps found and the expected effect of the action plan. No new facts.

### Appendices

| Appendix | Columns and rules |
| --- | --- |
| A, Indicators of Compromise | Type, Value, Context, First Seen (UTC), Source. Values in full, not defanged. |
| B, Evidence Register | Evidence ID, Description, Source system, Collected (UTC), Hash, Custodian |
| C, Initial Impact Assessment | As issued, unedited |
| D, Participants and RACI | Process × role, with R, A, C and I. A common split: the SOC manager is accountable for SOC activities, the CIO for keeping systems fit for purpose and patched, and the CISO is consulted. |
| E, Communications and Notifications Log | Timestamp, Audience, Channel, Message summary, Approved By, TLP |

## Writing and evidence conventions

These conventions keep reports comparable across incidents and readable by both people and parsers.

| Item | Convention | Example |
| --- | --- | --- |
| Timestamps | ISO 8601 UTC with `Z`. State the source timezone once if logs were converted. | `2023-10-18T08:15:36Z` |
| Durations | Minutes or hours with units | `11 min`, `5 h` |
| Hosts | As named in the asset inventory, in capitals | `CLIENT01`, `FILE01` |
| Accounts | `DOMAIN\user` for domain accounts, address for mailboxes | `TECH\SVCFILE01` |
| Files | Full path on first mention, file name after that | `C:\Users\a.jones\Documents\a_jones.kdbx` |
| IOCs in prose | Defanged | `hxxp://203.0.113[.]7/updater.exe` |
| IOCs in Appendix A | Full values | `203.0.113.7` |
| Money | Amount with ISO currency code | `CAD 132,500` |
| Evidence references | Evidence ID in brackets after the claim | `… executed updater.exe [E-07]` |
| Unknowns | `UNKNOWN:` plus what would resolve it | `UNKNOWN: exfil volume; proxy logs requested` |
| Assessments | "We assess" plus a confidence level: High, Moderate or Low | `We assess with moderate confidence that the vault master key is weak.` |

### Blameless language

| Avoid | Write instead |
| --- | --- |
| "Human error" as the category | "Phishing attack" or "malicious attachment incident" |
| "a.jones failed to spot the phish" | "The phishing email reached a.jones's inbox and the attachment was opened." |
| "IT didn't update the antivirus" | "Defender on CLIENT01 did not detect the payload; the signature management process did not ensure currency." |
| "The user caused the breach" | "The breach was enabled by implicit trust in internal accounts." |
| "Negligent", "careless", "should have known" | Describe the control that was missing, and its fix |

### Style

- Keep sentences under 25 words. Use active voice, past tense for events and present tense for current state.
- Define each acronym once. Keep tool names out of the executive summary.
- Use one fact per timeline row and one gap per bullet.
- Choose the TLP marking deliberately and record why. TLP 2.0 has four labels: TLP:RED, TLP:AMBER, TLP:GREEN and TLP:CLEAR. TLP:AMBER+STRICT limits sharing to the recipient's organization only.

## Worked example: INC20231018-001

This condensed example applies the standard to a training lab scenario. An attacker went from a phishing email
to employee personal data on a file server in about 11 minutes, and three root causes made it possible.

### Key timeline

| Timestamp (UTC) | Host | Event | ATT&CK |
| --- | --- | --- | --- |
| 2023-10-18T08:04:03Z | - | Phishing email with an ISO attachment delivered to two mailboxes | T1566.001 |
| 2023-10-18T08:04:39Z | CLIENT02 | Endpoint protection blocks the payload; SIEM alert | — |
| 2023-10-18T08:05:37Z | CLIENT01 | Payload executes and is detected but not blocked; SIEM alert | T1204.002 |
| 2023-10-18T08:07:43Z | CLIENT01 | Scheduled task created for persistence | T1053.005 |
| 2023-10-18T08:07:53Z | CLIENT01 | Recursive search of the user profile for documents and a password vault; vault taken | T1083 |
| 2023-10-18T08:08:26Z | CLIENT01 | Domain enumeration | T1087.002 |
| 2023-10-18T08:09:04Z | CLIENT01 | Domain password spray | T1110.003 |
| 2023-10-18T08:09:27Z | CLIENT01 | Kerberoasting | T1558.003 |
| 2023-10-18T08:11:17Z | CLIENT01 | Remote service execution on FILE01 with a service account | T1569.002 |
| 2023-10-18T08:15:36Z | FILE01 | Employee records file accessed and exfiltrated | T1039 |

A full report adds the Action / Response and Evidence columns. When two source timelines give different times
for the same event, reconcile them against the source logs and keep one time (P7).

### Cause map

Read each row from right to left: the effect, then why it happened.

| Effect | Cause | Evidence | Mitigation | Root? |
| --- | --- | --- | --- | --- |
| Employee file data breach | User account backdoored, AND employee file unprotected | Access log on FILE01 | Endpoint data protection (DLP) | No |
| User account backdoored | Malicious attachment opened | Process log on CLIENT01 | Monitoring; alert on new scheduled tasks | No |
| Attachment opened and executed | Antivirus ineffective, AND security training inadequate | No block record on CLIENT01 | Update antivirus; awareness training | No |
| Antivirus ineffective | Inadequate antivirus management | CLIENT02 blocked the same file | Improve the antivirus management process | **Yes** |
| Phish not recognized | Inadequate security training | Incident record | Improve training; phishing simulations | **Yes** |
| Employee file unprotected | Full-trust internal network | Audit: plaintext file, implicit trust in internal accounts | Zero Trust; MFA on sensitive resources | **Yes** |

```mermaid
flowchart RL
    RC1["RC-1: Inadequate antivirus management"] --> AV["Antivirus ineffective"]
    RC2["RC-2: Inadequate security training"] --> PH["Phish not recognized"]
    AV -->|AND| EX["Attachment opened and executed"]
    PH -->|AND| EX
    EX --> BD["User account backdoored"]
    RC3["RC-3: Full-trust internal network"] --> UF["Employee file unprotected"]
    BD -->|AND| BR["Employee file data breach"]
    UF -->|AND| BR
```

Fixing any one root cause would have stopped this attack, but all three need fixing. Short term: antivirus
management and training. Long term: Zero Trust.

### Impact: initial vs final

| Element | Initial | Final | Why it changed |
| --- | --- | --- | --- |
| Scope | CLIENT01, FILE01; CLIENT02 attempted | CLIENT01, FILE01; CLIENT02 confirmed clean | Investigation confirmed |
| Functional | None | None | No service disruption found. If another section reports an isolation window, reconcile the two (P7). |
| Informational | Privacy Breach (1 file) | Privacy Breach (2 datasets) | Re-investigation found the stolen password vault |
| Recoverability, data | Not Recoverable | Not Recoverable | Employees notified; payment cards cancelled and reissued |
| Long-term, financial | Not assessed | Zero Trust program added to the 5-year plan | Business consultation |

### Example lesson and action

`Lesson 4:` Key security changes, such as new scheduled tasks, went unalerted.

| Action ID | Action | Addresses | Term | Owner | Due | Success Measure |
| --- | --- | --- | --- | --- | --- | --- |
| ACT-04 | Alert on scheduled-task creation (Security event 4698; process creation of `schtasks.exe`) and add a SOC triage playbook | Gap: monitoring; Lesson 4 | Short | SOC Manager | YYYY-MM-DD | A test task fires an alert within 5 min; playbook published |

→ [Scheduled Task Investigation](../investigation/scheduled-task-investigation.md) · [Windows Event IDs](../../references/windows-event-ids.md)

## LLM generation contract

An LLM that drafts a PMR MUST follow these rules. A human reviewer MUST sign off before release, because the
model can only arrange the evidence it was given. The reusable prompt is on the
[templates page](post-mortem-report-templates.md#llm-drafting-prompt).

### Inputs to supply

| Input | Feeds sections | If missing |
| --- | --- | --- |
| Case record: timeline, alerts, assets, IOCs, evidence list | 3, 5, 6, A, B | Stop; the report cannot be built |
| Initial impact assessment as issued | 4, C | Mark section 4 "no baseline" |
| Containment, eradication and recovery actions with times | 3, 4, 9, 10 | `MISSING:` placeholders |
| Lessons-learned meeting notes | 7, 8 | `MISSING:` placeholders |
| Business input: costs, legal, HR, communications, regulator decisions | 4 | `PENDING:` with owner |
| Organization scales and RACI | 1, 9, D | Use the NIST scales; owner = `MISSING:` |

### Rules

1. Use only the supplied inputs. Never invent timestamps, hosts, accounts, IOCs, costs, owners, due dates, regulator outcomes or quotes.
2. Mark gaps inline as `MISSING: <item> — <who can supply it>`, and unverified claims as `ASSESSED (<High/Moderate/Low>)`.
3. Use the section order, headings and field names in this standard exactly.
4. Convert all times to ISO 8601 UTC. If the source timezone is unclear, write `MISSING: source timezone` and do not guess.
5. Write blamelessly. Never categorize an incident as "human error".
6. In root cause analysis, ask "why" until each chain ends at a control, process, architecture or decision. Never stop at the trigger or at a person.
7. Give every root cause and security gap at least one action, and trace every action back to one.
8. Map adversary behaviour to MITRE ATT&CK only when the evidence supports the specific technique. Otherwise write the tactic alone.
9. Recommend capabilities, not vendor products, unless the input names a product.
10. Defang IOCs in prose; give full values only in Appendix A.
11. Run a consistency pass before output: hosts, accounts, counts, times, ratings and recovery steps must agree across sections (P7). List any conflicts in the source as `CONFLICT:` rather than resolving them silently.
12. Output Markdown using the template, then a Self-check block: each [checklist](post-incident-checklist.md#5-review-the-report-quality-gate) item marked pass or fail, followed by every `MISSING`, `PENDING` and `CONFLICT` item.

## Related

- [Post-Mortem Report Templates](post-mortem-report-templates.md)
- [Incident Post-Mortem Checklist](post-incident-checklist.md)
- [Post-Incident Activity and Lessons Learned](post-incident-lessons-learned.md)
- [Eradication and Recovery](eradication-and-recovery.md)
- [Detection Development Lifecycle](../detection-engineering/detection-development-lifecycle.md)

## External Resources & White Papers

- [NIST SP 800-61r2 — Computer Security Incident Handling Guide (withdrawn April 2025; source of the impact scales)](https://csrc.nist.gov/pubs/sp/800/61/r2/final)
- [NIST SP 800-61r3 — Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [FIRST — Traffic Light Protocol (TLP) 2.0](https://www.first.org/tlp/)
- [MITRE ATT&CK — Enterprise Matrix](https://attack.mitre.org/matrices/enterprise/)
- [Microsoft Learn — Event 4698: A scheduled task was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)
- OffSec IR-200 (Foundational Incident Response), post-mortem reporting module — course material, not reproduced here.
