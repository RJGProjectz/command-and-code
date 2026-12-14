---
title: Incident Post-Mortem Checklist
type: workflow
languages: [MITRE ATT&CK]
tasks: [Incident Response, Governance]
category: Workflow
security_domain: Governance
author: RJGProjectz
date_created: 2026-12-13
last_updated: 2026-12-13
tags: [incident-response, post-mortem, post-incident, checklist, quality-gate, lessons-learned, root-cause, impact-assessment, evidence, report-review, release, nist-800-61]
aliases: [incident checklist, IR event checklist, post-mortem checklist, post-incident checklist, incident report review checklist, PMR quality checklist, incident closure checklist, lessons learned checklist, what to record during an incident]
difficulty: intermediate
verified: true
last_verified: 2026-12-13
---

# Incident Post-Mortem Checklist
> **Created**: 2026-12-13T00:00:00Z
> **Last Modified**: 2026-12-13T00:00:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: HANDLE INCIDENT DATA WITH CARE**
> This checklist produces the incident record. Before you share or act:
> 1. Keep every step **blameless**: record failed controls, not culprits.
> 2. Treat the case record and the report as **sensitive**. Set a TLP marking and share on need-to-know.
> 3. Confirm notification duties with privacy and legal. Do not decide them alone.

One checklist for every IR event, from the first alert to the released post-mortem report (PMR). It applies the
[PMR Standard](post-mortem-report-standard.md) and uses the
[report templates](post-mortem-report-templates.md). Print it or copy it into the case.

**Trigger:** a security incident is declared.

**Goal:** a report that passes review, with every action tracked and every lesson fed back into Preparation.

## Which form to use

| Incident | Form | Checklist sections |
| --- | --- | --- |
| Low severity, contained, no data loss, no critical-service outage, no external notice | [Short-form report](post-mortem-report-templates.md#short-form-report-low-severity) | 1, 2, 3, 4 and the items marked **(short)** in 5, then 6 |
| Everything else | [Full report](post-mortem-report-templates.md#full-report) | All |

## 1. During the incident: record what the report will need

The report can only arrange evidence that the case record holds. Capture these while you respond.

- [ ] Incident ID assigned in the case system (`INC<YYYYMMDD>-<NNN>`)
- [ ] Every action and observation logged with a UTC timestamp; source timezone noted for converted logs
- [ ] Evidence items given an ID, source system, collection time, hash and custodian as they are collected
- [ ] Indicators recorded in full with type, context, first-seen time and source
- [ ] Response events logged, not only attack events: alerts, triage start, containment, key decisions, briefings
- [ ] [Initial impact assessment](post-mortem-report-templates.md#initial-impact-assessment) issued and saved unedited
- [ ] Every internal briefing and external notification logged with audience, channel, approver and TLP
- [ ] Containment, eradication and recovery actions logged with start and end times
- [ ] Service outage start and end recorded per service

→ [Endpoint Triage](endpoint-triage.md) · [Automated Containment](automated-containment.md) · [Eradication and Recovery](eradication-and-recovery.md)

## 2. After recovery: hold the lessons-learned meeting

- [ ] Meeting scheduled as soon as possible after recovery (NIST: within several days)
- [ ] Moderator is a trained responder who did not handle the incident
- [ ] Responders, service owners, management and business teams (legal, HR, communications, privacy) invited
- [ ] Blameless ground rule stated at the start
- [ ] All eight questions answered, with "No finding" recorded where nothing came up
- [ ] Positive takeaways recorded, not only failures
- [ ] Whether training and exercises helped or fell short recorded
- [ ] [Meeting notes](post-mortem-report-templates.md#lessons-learned-meeting-notes) saved to the case

→ [Post-Incident Activity and Lessons Learned](post-incident-lessons-learned.md#1-hold-the-after-action-review-lessons-learned-meeting)

## 3. Before drafting: gather inputs and re-investigate

- [ ] Case record complete: timeline, alerts, assets, indicators, evidence list. Without it the report cannot be built.
- [ ] Initial impact assessment on hand, as issued
- [ ] Business input requested: costs, legal, HR, communications, regulator decisions. Each open item has an owner and a review date.
- [ ] Organization severity scale and RACI on hand
- [ ] Re-investigation done: SIEM search window widened around the initial compromise to catch missed activity
- [ ] Re-investigation result recorded, even when it is "nothing new"
- [ ] Conflicts between sources listed for reconciliation against the source logs

→ [Network Investigation](../investigation/network-investigation.md) · [Account Compromise Investigation](account-compromise.md)

## 4. Draft the report

- [ ] Correct template copied; headings and section order unchanged
- [ ] Header filled in: ID, date of incident (first malicious event), criticality, version, status, TLP, approver
- [ ] Timeline built with one event per row, in UTC, each with an evidence ID
- [ ] Cause map built from the observed effect back to a control, process, architecture or decision
- [ ] Each impact element shows the initial rating, the final rating and the reason for any change
- [ ] Every root cause and gap has an action with an owner, a due date and a success measure
- [ ] Metrics calculated from timeline rows
- [ ] Executive summary written last, with no fact that is absent from the body
- [ ] Gaps marked `MISSING:`, `PENDING:` or `UNKNOWN:`; nothing guessed
- [ ] If an LLM drafted it: the [generation contract](post-mortem-report-standard.md#llm-generation-contract) was followed and the Self-check block is attached

## 5. Review the report (quality gate)

A reviewer who did not write the report runs this check. The report is releasable only when every item passes.

**Structure**

- [ ] **(short)** All MUST sections are present, in order, under the standard headings
- [ ] **(short)** The header has ID, dates, criticality, version, status, TLP and approver

**Evidence and timeline**

- [ ] **(short)** Every timeline row has a UTC ISO 8601 timestamp and an evidence ID
- [ ] **(short)** Inferred times are marked `~` and explained
- [ ] **(short)** Response events (alerts, containment, decisions, notifications) appear alongside attack events
- [ ] **(short)** IOCs are defanged in prose and in full in Appendix A

**Root cause**

- [ ] **(short)** The initial point of compromise names a host, account, time and evidence
- [ ] **(short)** Every causal chain ends at a control, process, architecture or decision, never a person
- [ ] A cause map table is present, with evidence and mitigation for each cause
- [ ] **(short)** Post-incident re-investigation was done, and its result is recorded (even "nothing new")

**Impact**

- [ ] Each element shows initial rating, final rating and the reason for any change
- [ ] Functional, informational and recoverability ratings use the defined scales
- [ ] All four long-term consequences are addressed, or marked PENDING with an owner
- [ ] Regulatory notification decisions name the regulator, the test applied and the date

**Lessons and actions**

- [ ] All eight lessons-learned questions are answered
- [ ] Positive takeaways are recorded, not only failures
- [ ] **(short)** Every root cause and gap maps to at least one action
- [ ] **(short)** Every action is specific, with an owner, due date and success measure

**Metrics and language**

- [ ] Each metric is defined from event to event, with no bare "MTTR"
- [ ] **(short)** No blame language and no "human error" category
- [ ] **(short)** Facts, assessments (with confidence) and unknowns are clearly separated
- [ ] **(short)** Consistency pass done: hosts, accounts, counts, times, ratings and recovery steps agree across sections

## 6. Release and follow up

- [ ] The accountable owner has signed off; status set to Final and version recorded
- [ ] Report distributed to the list in the header, at the stated TLP
- [ ] Actions entered in the tracking system
- [ ] Lessons fed back into playbooks, detections and training
- [ ] Time to retrospective and the other response metrics added to the monthly trend record
- [ ] Evidence retained per policy and any legal hold
- [ ] `PENDING` items have a review date; the report is reissued with a new version when they resolve
- [ ] Action due dates reviewed until every action is Done and its success measure is verified

| Finding at review | Action |
| --- | --- |
| A checklist item fails | Return the report to the author; status stays In review |
| Sources conflict and logs cannot settle it | Keep both values under `CONFLICT:` and state which one the report uses and why |
| Business input is late | Release with `PENDING: <owner>, <review date>`; do not guess |
| New activity found by re-investigation | Reopen the incident; update scope, impact and the timeline before release |

→ [Detection Development Lifecycle](../detection-engineering/detection-development-lifecycle.md) · [Alert Tuning and False Positive Management](../detection-engineering/alert-tuning-false-positive-management.md) · [Hardening](../hardening/index.md)

## Related

- [Incident Post-Mortem Report (PMR) Standard](post-mortem-report-standard.md)
- [Post-Mortem Report Templates](post-mortem-report-templates.md)
- [Post-Incident Activity and Lessons Learned](post-incident-lessons-learned.md)
- [Eradication and Recovery](eradication-and-recovery.md)

## External Resources & White Papers

- [NIST SP 800-61r2 — Computer Security Incident Handling Guide (§3.4 Post-Incident Activity; withdrawn April 2025)](https://csrc.nist.gov/pubs/sp/800/61/r2/final)
- [NIST SP 800-61r3 — Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [FIRST — Traffic Light Protocol (TLP) 2.0](https://www.first.org/tlp/)
