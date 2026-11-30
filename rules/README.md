# Custom Wazuh rule exports

These are the **original custom XML rule files** exported from the lab's Wazuh manager on 30 November 2026. They are kept as observed, not rewritten from the screenshots. The lab uses Wazuh **4.14.10**, Windows 10, and Sysmon.

| Case | Original XML | Rule ID | Level | Detection |
| --- | --- | --- | --- | --- |
| [01 — OneDrive false-positive tuning](../use-cases/01-onedrive-false-positive-tuning.md) | [`soc_lab_tuning.xml`](soc_lab_tuning.xml) | `100110` | 5 | Known OneDrive updater → explorer context |
| [02 — Encoded PowerShell](../use-cases/02-encoded-powershell.md) | [`soc_encoded_powershell.xml`](soc_encoded_powershell.xml) | `100120` | 8 | `powershell.exe` with selected encoded-command arguments |
| [03 — Registry Run Key persistence](../use-cases/03-registry-runkey-persistence.md) | [`soc_registry_persistence.xml`](soc_registry_persistence.xml) | `100130` | 9 | Run entry pointing into selected user-writable paths |
| [04 — Scheduled Task persistence](../use-cases/04-scheduled-task-persistence.md) | [`soc_scheduled_task.xml`](soc_scheduled_task.xml) | `100140` | 9 | `schtasks.exe /Create /SC ONLOGON` targeting selected user-writable paths |

## Provenance and checks

The files were copied from `/var/ossec/etc/rules/` on the manager, transferred over SCP, and reviewed as source files. All four passed an XML structure check; their patterns compiled in an independent regex check and distinguished one representative positive from one representative negative test each. These local checks are not a substitute for the Wazuh analysis engine.

The associated use cases report the actual Wazuh observations and their limitations. In particular, `100140` passed `wazuh-analysisd -t` and a positive/negative live check; the other cases have previously recorded lab observations. No new server-side deployment or live retest was performed during this export.

## Known detection limits

- `100110` is a narrow **severity-tuning** rule for a known process/parent/command-line combination. It does not establish that all OneDrive activity is benign.
- `100120` uses an encoded argument pattern and `powershell.exe`. Other switches, interpreters, encodings or obfuscation formats may fall outside its scope.
- `100130` covers selected user-profile Temp and Downloads paths, not every writable or startup location.
- `100140` covers a particular `schtasks.exe` command-line form and selected directories, not every method of scheduled-task creation.

The source files contain no obvious passwords, API keys, local addresses, or user identifiers. Do not upload `ossec.conf`, server secrets, or unrestricted raw alert archives. Review/redact screenshot copies separately before public release.
