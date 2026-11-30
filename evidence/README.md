# Evidence register

Ten screenshots from the Windows/Wazuh lab were uploaded on 26 November 2026 and linked from the three use-case write-ups. These are lab screenshots, not external illustrations.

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

Screenshots may contain private IP addresses, local usernames, desktop paths, and unrelated application data. Review and redact **copies** for public release while preserving the original evidence in private storage. Do not alter alert fields or rule IDs.

## Case 04 — Scheduled Task detection (upload pending)

The selected screenshots are prepared in a separate private upload bundle. They are **not yet present in the repository**. Upload them directly to `evidence/`, preserving these filenames:

| Screenshot | Description |
| --- | --- |
| `04-01-windows-event-106.jpg` | Atomic scheduled-task registration and local Event ID 106 |
| `04-02-wazuh-baseline-67014.jpg` | First Wazuh Task Scheduler alert |
| `04-03-sysmon-commandline.jpg` | Sysmon Event ID 1 and `schtasks.exe` process context |
| `04-04-base-rule-61603.jpg` | Sysmon base rule inspected on the manager |
| `04-05-custom-rule-100140-validation.jpg` | Custom XML and successful configuration check |
| `04-06-live-positive-task-created.jpg` | Positive task creation in Windows |
| `04-07-positive-rule-100140.jpg` | Wazuh live positive, custom level 9 |
| `04-08-negative-baseline-67014.jpg` | Baseline task registration for both cases |
| `04-09-negative-no-new-100140.jpg` | Only prior positive custom alert remains |
| `04-10-negative-taskname-confirmation.jpg` | Negative task name in Event ID 106 |
| `04-11-cleanup-confirmed.jpg` | Deletion and final no-task result |

The original uncropped files remain part of the lab conversation archive. These selected crops retain the visible fields supporting the case notes.
