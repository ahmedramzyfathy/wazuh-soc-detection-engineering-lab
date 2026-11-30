# Wazuh SOC Detection Engineering Lab

Hands-on Windows detection and investigation exercises using **Wazuh 4.14.10**, **Sysmon**, **Atomic Red Team**, and **VMware Workstation**. I started from endpoint telemetry and the built-in Wazuh rules, then wrote or tuned narrowly scoped XML detections and checked their behavior against controlled test cases.

This is a **home-lab portfolio**, not a production detection pack. A matching rule identifies behavior worth investigating; it does not by itself confirm compromise.

## Lab architecture

```mermaid
flowchart LR
    subgraph Lab["VMware test environment"]
        Win["Windows 10 endpoint<br/>SOC-WIN-ENDPOINT<br/>Sysmon + Atomic Red Team"]
        Agent["Wazuh agent<br/>EventChannel collection"]
        Mgr["Wazuh manager 4.14.10<br/>SOC-WAZUH-SERVER<br/>Local XML rules"]
        UI["Wazuh dashboard<br/>Threat Hunting"]
        Win --> Agent --> Mgr --> UI
    end
```

The endpoint supplies **Sysmon Process Create (Event ID 1)** and **Registry Value Set (Event ID 13)** telemetry. For the Scheduled Task case, I also enabled the **Task Scheduler Operational** channel to collect **Event ID 106**. See [lab environment notes](docs/lab-environment.md).

## Investigated cases

| Use case | Technique / focus | Custom rule | Observed result |
| --- | --- | --- | --- |
| [01 — OneDrive false-positive tuning](use-cases/01-onedrive-false-positive-tuning.md) | Contextual severity tuning for an `explorer.exe` alert | `100110`, level 5 | Original `61640` level-12 alert, tuned replay, and negative check |
| [02 — Encoded PowerShell](use-cases/02-encoded-powershell.md) | `T1059.001` — PowerShell | `100120`, level 8 | Atomic test, live custom alert, and benign PowerShell control |
| [03 — Registry Run Key persistence](use-cases/03-registry-runkey-persistence.md) | `T1547.001` — Registry Run Keys | `100130`, level 9 | Live positive and negative cases, Sysmon telemetry troubleshooting, cleanup |
| [04 — Scheduled Task persistence](use-cases/04-scheduled-task-persistence.md) | `T1053.005` — Scheduled Task | `100140`, level 9 | Event ID 106, Sysmon Event ID 1, live positive and sampled negative, cleanup |

## Investigation method

1. Identify the expected Windows activity and relevant log source.
2. Generate a benign or controlled Atomic Red Team test in the VM.
3. Check host telemetry, then inspect the existing Wazuh alert and relevant fields.
4. Create or tune a narrowly scoped custom rule, preserving the baseline.
5. Check the configuration and observe a matching positive; run a separate benign negative control.
6. Record timestamps, rule IDs, outcomes, limitations, and removal of test artifacts.

### Practical lessons from the lab

- **Field context matters:** the OneDrive case used image, parent image, and parent command-line conditions instead of suppressing every `explorer.exe` event.
- **Collection comes before detection:** the Registry case initially lacked Sysmon Event ID 13 until the logging configuration was adjusted.
- **Stored field formatting matters:** the Registry regex needed adjustment for the actual backslash representation in Wazuh.
- **A general alert is not a targeted detection:** the Scheduled Task investigation distinguished broad command-shell rules from a custom task-creation pattern.
- **Registration is not execution:** Task Scheduler Event ID 106 shows that a task was registered, not that its action ran.

## Project files

- [Detailed use-case write-ups](use-cases/) — test steps, decisions, recorded Wazuh outcomes, and blind spots.
- [Original exported XML rules](rules/) — `100110`, `100120`, `100130`, and `100140`, with [rule notes](rules/README.md).
- [Evidence register](evidence/README.md) — 21 selected screenshots referenced from the cases.
- [Lab environment](docs/lab-environment.md) — components and a key logging troubleshooting example.
- [Publication checklist](docs/publication-checklist.md) — final image/privacy and reproducibility checks.

## Validation scope

The results are **individual lab observations**, not detection-coverage statistics or a measured false-positive reduction. Several test executable paths were intentionally nonexistent, and no malware execution is claimed. Some screenshots show only a dashboard query and hit count rather than expanded alert details; their captions explain that limit.

**Publication safety:** this source repository contains screenshots with local account/host identifiers. Keep it private until sanitized public assets have been prepared. Replacing an image does not erase earlier versions from Git history; a clean public export is preferable.

## Future improvements

Extend test variations and negative controls, capture expanded Wazuh event details and manager-side test output, and evaluate additional persistence and endpoint investigation scenarios.
