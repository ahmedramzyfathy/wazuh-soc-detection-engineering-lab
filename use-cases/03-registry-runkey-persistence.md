# 03 — Registry Run Key persistence detection

**Status:** Live positive and negative tests passed  
**Dates:** 25–26 November 2026  
**Technique:** `T1547.001` — Registry Run Keys / Startup Folder  
**Telemetry:** Sysmon Event ID 13 — Registry Value Set  
**Baseline:** `92300` (level 0 parent), `92302` (level 6)  
**Custom rule:** `100130` / Level 9

**Rule XML:** [`soc_registry_persistence.xml`](../rules/soc_registry_persistence.xml) — direct export of the lab rule.

## Test objective

Identify a Run Key value that references an executable in a user-writable directory, without classifying every Startup change as malicious. The test wrote placeholder paths; no malware was created or run.

## Initial telemetry gap

Atomic Red Team `T1547.001-1` added a `Run` value. The value existed in the Registry, but no Sysmon Event ID 13 was initially available. Sysmon reported `No rules installed`. A targeted configuration was loaded for Run and RunOnce Registry modifications and Process Create telemetry was retained. Retesting then produced Event ID 13, and Wazuh generated the default `92302` alert.

```powershell
Invoke-AtomicTest T1547.001 -TestNumbers 1
```

## Baseline detection review

The Wazuh parent rule `92300` checked Sysmon registry telemetry and an autostart-related TargetObject. Rule `92302` added the condition that `reg.exe` modified the entry. The default rule alerted at level 6, but did not distinguish the destination executable path.

## Custom detection and troubleshooting

The new `100130` rule chained from `92300` and examined `win.eventdata.details` for an executable path under the user's `AppData\Local\Temp` or `Downloads`.

The first regex did not match the doubled backslash representation in the ingested alert. A Python test against the actual stored field returned `NO MATCH`; a revised expression allowing one or more backslashes returned `MATCH`. After `wazuh-analysisd -t` passed and the manager restarted, the live retest was successful.

This was a field-format mismatch, not a failure to collect the Windows event.

## Positive test

A placeholder executable path was written to the user's Temp folder through a new Run value. Wazuh generated **rule `100130`, level 9**.

## Negative test

A separate Run value referenced `C:\Program Files\SOC-Lab\safe-demo.exe`. That event produced **the original `92302`, level 6**, and did not trigger `100130`. This verified the intended path distinction for the two sampled values.

## Cleanup

Four named test entries were removed from the current user's Run key. The subsequent query showed the existing OneDrive and Edge autostart entries, with the test values absent.

## Limitations

- The test paths referred to nonexistent executables.
- A writable path is suspicious context, not proof of malware.
- The regex covers selected directory forms, not every writable path, variable expansion, or interpreter invocation.
- The positive and negative checks are individual lab samples, not production false-positive-rate measurements.


## Evidence screenshots

**Sysmon telemetry.** Event ID 13 shows `reg.exe` updating the Run key with a test executable path under `Temp`.

![Sysmon Event ID 13 Registry value change](../evidence/03-sysmon-event-13.jpg)

**Positive test.** The Events view shows one custom rule `100130` (level 9) alert. The row shows the rule and level, not the matched registry path; the rule only matches Temp and Downloads paths.

![Wazuh positive detection rule 100130](../evidence/01-positive-100130.jpg)

**Negative test comparison.** The query lists two alerts: baseline rule `92302` (level 6) and custom rule `100130` (level 9). Per the lab record, `92302` came from the Program Files value and `100130` from the Temp value; the rows do not show the registry paths.

![Wazuh baseline versus custom registry alert](../evidence/02-positive-negative-comparison.jpg)

**Cleanup.** After removing the named test Run values, the Registry query displayed the pre-existing startup entries. The screenshot also retains an earlier PowerShell parsing error; the subsequent successful `reg.exe delete` results and final query are the relevant cleanup evidence.

![Registry cleanup verification](../evidence/04-cleanup.jpg)
