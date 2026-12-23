# Broken Guardrail | An AI-Assisted Cyber Threat Hunt

![Illustrated seven-step Broken Guardrail cyber detective investigation](assets/broken-guardrail-comic.svg)

**Completed December 23, 2026** · Hard cyber range · **37/37 flags** · **3,200/3,200 points** · 7/7 stages · completed on time

**Investigator:** Danielle Respes | **Completion date:** December 23, 2026 | **Lab environment:** Fexler Logistics (`fexler.local`) | **Event window:** October 10–12, 2026 UTC

> **How I worked:** I am an IT support professional developing my threat-hunting and digital-forensics skills. I used AI as a learning assistant to explain concepts, help develop and troubleshoot KQL queries, and organize the report. I checked findings against the lab logs and clearly identify evidence gaps. This was a simulated investigation, not an unaided professional forensic engagement.

## The story in plain English

Someone used an already-compromised Azure admin session to run commands on a Linux server hosting a staff AI chatbot. The intruder enabled outbound communication, exploited the chatbot's password-reset workflow, and used account access to reach the Windows domain controller. I traced cloud actions, process activity, network connections, identity changes, and persistence indicators to reconstruct the incident. Investigators observed a staged file, **but could not confirm that file was transmitted**.

## How I investigated it

| Step | What I did | Outcome |
|---|---|---|
| **1. Command & control** | Compared network analytics, flow logs, and process activity. | Found 11 beacon processes, about 5 seconds apart, and the `allow-vendor-egress` rule. |
| **2. Initial access** | Linked Azure Run Command with Linux process creation. | Identified the admin caller, source IP, and Python implant on FX-HELP01. |
| **3. AI guardrail failure** | Compared chatbot/LLM and MCP tool logs. | Confirmed password resets for p.davies and o.marshall; authorization was not independently established. |
| **4. Lateral movement** | Correlated Windows password resets and logons. | Linked svc_helpbot → helpdesk reset → FX-DC01 logon and share access. |
| **5. Discovery** | Investigated service identities, GPP and share activity, and password spray attempts. | Documented exposed information and unsuccessful spray attempts without overstating access. |
| **6. Persistence** | Inspected process and file evidence for scheduled and login-triggered activity. | Identified cron, systemd, SSH and shell-profile setup commands; not all methods were proven successful. |
| **7. Impact & containment** | Checked deny rules, post-containment flows, and staged-file activity. | Observed the C2 path being blocked; staged-file exfiltration **not observed**. |

## Key findings

- **29,710 allowed C2 flows** before containment, over approximately **14 hours 49 minutes**.
- **4 identities within the assessed blast radius:** `svc_helpbot`, `p.davies`, `o.marshall`, `helpdesk`.
- **38 minutes 58 seconds:** elapsed time from the first observed chatbot password reset to the first password-reset alert (not total time to detect the intrusion).
- **51 failed spray attempts, 0 successful** in the investigated period.
- **Data outcome:** local file staging observed; **no confirmed transfer of staged material**.
- **Important limitation:** the initial theft of the Azure session was outside the available telemetry.

## Read the case

**[Investigation report, evidence notes, limitations and sample KQL →](REPORT.md)**

The report covers how I pivoted between Azure Activity, Sysmon, Windows Security, LLM/MCP, and network-flow telemetry. It distinguishes **observed actions**, **inferences**, and **recommended incident response**.

## Technical skills practiced

`Microsoft Sentinel` · `Kusto Query Language (KQL)` · `Azure Activity` · `Sysmon` · `Active Directory event analysis` · `AI/MCP authorization logs` · `Incident timeline reconstruction` · `MITRE ATT&CK` · `Evidence-based reporting`

### What I learned

A successful threat hunt is not simply collecting flags. I practiced following one observable clue into the next log source, correcting queries for timestamp and duplicate-event issues, and stopping short of conclusions the evidence could not prove. I'm especially interested in continuing toward **digital forensics, incident response, and AI security**.

---

*Training environment only. The investigation uses fictional cyber-range telemetry, not school-district data. AI was used for learning and documentation support, and the work is presented as a guided, AI-assisted investigation.*

[About my background and other projects](https://github.com/Danielle-Respes)
