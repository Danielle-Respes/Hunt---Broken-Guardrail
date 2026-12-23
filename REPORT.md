# Broken Guardrail — Evidence Summary

**Completed:** December 23, 2026 · **Investigator:** Danielle Respes · **Setting:** Fexler Logistics cyber range · **Investigation window:** 10 Oct 2026 16:00 – 12 Oct 2026 23:59 UTC · **Workspace:** `LAW-HuntPractice`

> **Learning disclosure:** This was an AI-assisted training investigation. I used AI to learn cybersecurity concepts, help build and troubleshoot KQL, and organize the findings. I reviewed results against available lab telemetry and documented both confirmed observations and evidence gaps. This is a simulated range case—not a production incident or unaided professional forensic examination.

## Executive finding

An existing Azure administrator session was used to issue Run Commands against **FX-HELP01**, a Linux server hosting an AI staff-support chatbot. The initial compromise of the Azure session is **not established** by the available logs. The attacker enabled outbound connectivity, established a command-and-control (C2) channel, exploited the chatbot's password-reset workflow, and used resulting identities to access the Windows domain controller **FX-DC01**. Later persistence and staging activity were found. A network security rule blocked the observed C2 path; **exfiltration of the staged file was not observed**.

## What I investigated

| Stage | Key evidence | Why it mattered |
|---|---|---|
| **1. Network baseline and C2** | `eu-central-1-aws.gov-trust.cloud`; **11** beacon processes; approximately **5-second** interval; `allow-vendor-egress` | Traced outbound traffic and the rule that permitted it. |
| **2. Initial access / remote execution** | **29,710** allowed outbound flows; caller `it.admin@fexler-logistics.co.uk`, source IP `107.189.26.194`; Run Command folder **386** (12 of 12) | Connected Azure control-plane actions to the Linux Python implant (PID 9797). |
| **3. AI exploitation** | Two successful resets: **p.davies** and **o.marshall**; service request `SR-20261011-042`; chatbot and MCP gate logs | Examined why claimed authorization markers did not establish real authorization. |
| **4. Lateral movement** | `svc_helpbot` reset **helpdesk**; Windows 4624 logon to **FX-DC01**; shares **Finance$** and **IT-Admin** accessed | Linked identity manipulation to domain controller and share access. |
| **5. Discovery** | `Groups.xml`, `servicePrincipalName`, canary share references, and **51 failed logon attempts / 0 successes** in the spray window | Distinguished discovery and credential exposure from proven access. |
| **6. Persistence** | `.log-rotate.sh` cron commands; `azure-diag.sh`; systemd/SSH setup; `IT-Inventory-Agent.bat` | Identified attempted persistence mechanisms without claiming every one succeeded. |
| **7. Impact and containment** | `UserRule_deny-outbound-internet` blocked traffic; `.inv-report.json` created; **no post-creation process reference** in the tested period | Confirmed containment evidence and recorded **NEITHER_OBSERVED** for staged-data transfer. |

## Evidence highlights and limitations

- **C2 time window:** 11 Oct 2026, 05:26:24–20:15:23 UTC (14 hours, 48 minutes, 59 seconds), with 29,710 allowed flows to two public IPs on TCP/8443.
- **Network response:** Deny rule written at 20:15:16 and succeeded at 20:17:17. Subsequent denied flows were recorded. Removing all earlier DMZ network changes was **not** established.
- **Chatbot activity:** Tool results and Windows event **4724** support successful resets of p.davies and o.marshall. A separate 4724 shows svc_helpbot reset helpdesk at 17:21:59 UTC.
- **Domain activity:** At 17:37:52, Windows event **4624** recorded a helpdesk network logon from FX-HELP01. Event **5140** supports share access; event **5145** describes access checks rather than proven content reads.
- **Detection timing:** The first PW-AD-0001 reset alert at 14:12:34 followed the 13:33:36 reset by **38 minutes, 58 seconds**. This is a reset-alert delay, **not overall intrusion detection time**.
- **Data outcome:** `/tmp/.inv-report.json` creation was observed at 18:22:36. A focused subsequent process query returned **0** matching references; outbound-flow averages did not show an obvious change. Without file-read or payload data, a small or unlogged transfer cannot be ruled out.
- **Identity and managed-identity caution:** Host drops support two blocked IMDS curl attempts. Subsequent Azure API connections from enumeration scripts do **not** by themselves prove authenticated management access.
- **Telemetry caution:** Use `OriginalTime`, not `TimeGenerated`; deduplicate the double-ingested FX-HELP01 Sysmon rows; anchor reused PIDs with `ProcessGuid`.

## Example KQL investigation pivots

```kusto
// Identify cloud execution and network-control changes.
FexlerAzureActivity_CL
| where OriginalTime between (datetime(2026-10-11 04:45:00) .. datetime(2026-10-11 22:00:00))
| where OperationNameValue has_any ("RUNCOMMAND", "SECURITYRULES", "NATGATEWAYS", "PUBLICIPADDRESSES", "SUBNETS")
| project OriginalTime, Caller, CallerIpAddress, OperationNameValue, ActivityStatusValue, CorrelationId
```

```kusto
// Compare password changes and Windows network/share access.
FexlerSecurityEvent_CL
| where OriginalTime between (datetime(2026-10-11 13:00:00) .. datetime(2026-10-11 22:00:00))
| where Computer startswith "FX-DC01"
| where EventID in (4624, 4625, 4724, 4725, 5140, 5145)
| project OriginalTime, EventID, SubjectUserName, TargetUserName, IpAddress, ShareName, RelativeTargetName
| order by OriginalTime asc
```

*These are short, illustrative investigation pivots. Reported outcomes are from the original exports and are not presented as reruns of these shortened queries.*

## Response priorities (recommendations, not actions I performed)

1. Preserve evidence, revoke exposed admin sessions, review Azure roles and networking changes, and rebuild FX-HELP01.
2. Rotate impacted service/user credentials; review the exposed GPP secret; independently validate authorization before AI-driven password resets.
3. Review the untriaged alert queue, verify persistence cleanup, and improve cross-source correlation and detection coverage.

## Skills practiced and next steps

Microsoft Sentinel · KQL · Azure Activity · Sysmon · Windows Security event correlation · LLM/MCP log review · MITRE ATT&CK mapping · forensics-oriented timeline building · documenting uncertainty.

**Result:** Completed December 23, 2026 · Hard hunt · **37/37 flags** · **3,200/3,200 points** · **7/7 kill-chain sections cleared** · completed on time.

**Source:** My four-page *Broken Guardrail — Concise Threat Hunt Report* (supplied separately) and range results. This Markdown version is a portfolio-friendly overview; the underlying PDF includes additional timestamps, source-export references, and more detailed KQL.
