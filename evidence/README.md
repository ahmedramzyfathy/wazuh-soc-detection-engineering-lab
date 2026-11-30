# Evidence register

Ten screenshots for cases 01–03 and eleven screenshots for case 04 have been uploaded and linked from the four use-case write-ups. These are lab screenshots, not external illustrations.

| Case | Screenshot | What it shows |
| --- | --- | --- |
| OneDrive | [01-baseline-61640.jpg](01-baseline-61640.jpg) | Original rule `61640`, level 12 |
| OneDrive | [02-tuned-100110.jpg](02-tuned-100110.jpg) | Tuned rule `100110`, level 5 |
| PowerShell | [01-atomic-test.jpg](01-atomic-test.jpg) | Controlled Atomic Red Team execution |
| PowerShell | [02-wazuh-positive.jpg](02-wazuh-positive.jpg) | Rule `100120`, level 8 |
| PowerShell | [03-mitre-fields.jpg](03-mitre-fields.jpg) | `T1059.001` MITRE field in detection |
| PowerShell | [04-negative-control.jpg](04-negative-control.jpg) | Normal PowerShell command control |
| Registry | [03-sysmon-event-13.jpg](03-sysmon-event-13.jpg) | Sysmon Registry Value Set telemetry |
| Registry | [01-positive-100130.jpg](01-positive-100130.jpg) | Custom registry rule `100130`, level 9 |
| Registry | [02-positive-negative-comparison.jpg](02-positive-negative-comparison.jpg) | Baseline rule `92302` versus custom `100130` |
| Registry | [04-cleanup.jpg](04-cleanup.jpg) | Named lab Run values removed |

## Before making the repository public

**The images have now been visually audited:** some include local usernames, machine names, a private IP address, or unrelated browser tabs. These are **raw private-lab evidence**, not sanitized public-release copies. Create redacted assets for a new public repository; replacing or deleting files in this repository does not remove the originals from commit history. Do not alter evidence fields, timestamps, rule IDs, or test outcomes.

## Case 04 — Scheduled Task detection (uploaded and linked)

All eleven screenshots were uploaded to `evidence/` on 30 November 2026 and linked from the [case 04 write-up](../use-cases/04-scheduled-task-persistence.md):

| Screenshot | Description |
| --- | --- |
| `04-01-windows-event-106.jpg` | Agent logging check and successful Atomic test; Event 106 output is in 04-03 |
| `04-02-wazuh-baseline-67014.jpg` | Wazuh Event ID 106 filter returns one hit; rule ID/level not visible in crop |
| `04-03-sysmon-commandline.jpg` | Both Event ID 106 task registration and Sysmon Event ID 1 command line |
| `04-04-base-rule-61603.jpg` | Sysmon base rule inspected on the manager |
| `04-05-custom-rule-100140-validation.jpg` | Custom rule XML visible; validator result not visible in crop |
| `04-06-live-positive-task-created.jpg` | Positive task creation confirmed; action path truncated on right |
| `04-07-positive-rule-100140.jpg` | Wazuh rule 100140 query returns one hit; detail row not shown |
| `04-08-negative-baseline-67014.jpg` | Baseline rule 67014 filter returns two hits; detail rows not shown |
| `04-09-negative-no-new-100140.jpg` | Rule 100140 filter remains at one hit after benign control |
| `04-10-negative-taskname-confirmation.jpg` | Task name and Event ID 106 visible; host/user/IP require redaction |
| `04-11-cleanup-confirmed.jpg` | Intermediate negative task still exists, then is deleted; final query has no output |

The original uncropped files remain part of the lab conversation archive. These selected crops retain the visible fields supporting the case notes.

**Evidence quality:** Several Case 04 dashboard screenshots show queries/counts without expanded rows. Read the accompanying [case report](../use-cases/04-scheduled-task-persistence.md) for precise interpretation and [publication checklist](../docs/publication-checklist.md) for outstanding public-release work.
