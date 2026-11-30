# Wazuh SOC Detection Engineering Lab

Practical detection engineering and investigation work in an isolated Windows/Wazuh lab. The work focuses on collecting telemetry, understanding existing detections, writing narrowly scoped rules, and testing what does **and does not** trigger them.

**Environment:** Windows 10 endpoint (`SOC-WIN-ENDPOINT`), Sysmon, Wazuh 4.14.10 (`SOC-WAZUH-SERVER`), VMware Workstation, and Atomic Red Team. Logs are forwarded from the endpoint to Wazuh for analysis.

> **Project state:** Working documentation, not a production detection pack. Four cases have observed lab results. The ten screenshots for cases 01–03 have been uploaded and linked; case 04 evidence screenshots are pending upload. Live rule source exports and a final privacy review are required before making this repository public.

## Recorded use cases

| Case | Detection | Wazuh rule | Observed validation |
| --- | --- | --- | --- |
| [01 — OneDrive false-positive tuning](use-cases/01-onedrive-false-positive-tuning.md) | Constrain a broad `explorer.exe` alert using known OneDrive parent context | `100110`, level 5 | Original alert and tuned replay observed; negative control recorded |
| [02 — Encoded PowerShell](use-cases/02-encoded-powershell.md) | Sysmon process creation with encoded PowerShell argument | `100120`, level 8 | Atomic test, custom alert, and normal PowerShell control |
| [03 — Registry Run Key persistence](use-cases/03-registry-runkey-persistence.md) | Startup entry pointing into user-controlled Temp/Downloads location | `100130`, level 9 | Positive and negative live tests, with cleanup |
| [04 — Scheduled Task creation](use-cases/04-scheduled-task-persistence.md) | ONLOGON task via `schtasks.exe`, referencing a user-writable path | `100140`, level 9 | Event 106, Sysmon Event 1, live positive and negative tests, cleanup |

The listed rules represent **lab detection behavior**, not confirmed malicious incidents. A matched alert is an investigation lead, not proof of compromise.

## Detection workflow

1. Generate a controlled behavior and confirm the host-side change.
2. Identify the telemetry and inspect the relevant Sysmon fields.
3. Check the Wazuh baseline detection before adding or tuning rules.
4. Write or refine a scoped detection condition.
5. Validate configuration, then run a positive test and a benign negative control.
6. Save evidence, document blind spots, and clean up test artifacts.

## Repository layout

- [`use-cases/`](use-cases/) — investigation notes with actual observations and limits.
- [`evidence/`](evidence/) — uploaded lab screenshots; see [evidence register](evidence/README.md).
- [`rules/`](rules/) — rule export checklist and rule source pending direct verification.
- [`docs/`](docs/) — lab components, follow-up work, and publication checks.

## Scope and limitations

- All exercises were run in a controlled virtual lab.
- Test inputs are intentionally harmless. No malicious payload execution is claimed.
- No production false-positive rate, detection coverage percentage, or false-positive reduction percentage has been measured.
- A positive match establishes behavior for a tested sample only; it does not establish broad technique coverage.
- Raw IP addresses, usernames, and other local identifiers in evidence must be reviewed before public release.

## Next work

Scheduled Task persistence (`T1053.005`) has been validated and documented. The corresponding screenshots and the authoritative rule XML still need repository upload and final review.
