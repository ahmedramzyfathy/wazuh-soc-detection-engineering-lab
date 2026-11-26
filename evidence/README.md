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
