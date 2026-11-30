# 02 — Detecting encoded PowerShell execution

**Status:** Live detection observed  
**Date:** 23 November 2026  
**Technique:** `T1059.001` — PowerShell  
**Source:** Sysmon Event ID 1 — Process Create  
**Custom rule:** `100120` / Level 8

**Rule XML:** [`soc_encoded_powershell.xml`](../rules/soc_encoded_powershell.xml) — direct export of the lab rule.

## Question

Can this lab distinguish a PowerShell command launched with an encoded-command switch from a routine PowerShell process?

## Test execution

Atomic Red Team test `T1059.001-17` executed successfully:

```powershell
Invoke-AtomicTest T1059.001 -TestNumbers 17
```

Sysmon recorded `cmd.exe` launching `powershell.exe` with an encoded argument. A generic command-shell alert `92032` (level 3) was also observed; it did not distinguish the encoded argument.

## Detection

The local detection checked the PowerShell image and command-line argument pattern, including encoded-command switches, and associated the alert with MITRE `T1059.001`. The rule did not decode the contents of the Base64 argument or determine malicious intent.

## Positive test

Wazuh returned **`100120`, level 8** for the simulated encoded invocation. The rule metadata showed the intended MITRE technique. The positive alert and details were captured as screenshots.

## Negative control

A non-encoded command was executed:

```powershell
powershell.exe -NoProfile -Command "Write-Output 'SOC-LAB-NORMAL-TEST'"
```

Sysmon recorded the process; no **new** `100120` alert appeared within the inspected search window.

## Limits

The validation used a specific Atomic Test sample, not an exhaustive set of PowerShell argument variations. Encoded commands can also be legitimate. Original XML and evidence screenshots are uploaded; public-release privacy review is pending.


## Evidence screenshots

**Atomic Red Team execution.** Controlled `T1059.001-17` test output.

![Atomic Red Team encoded PowerShell test](../evidence/01-atomic-test.jpg)

**Positive Wazuh alert.** The Events view shows the encoded PowerShell detection, rule `100120`, level 8.

![Wazuh encoded PowerShell rule 100120](../evidence/02-wazuh-positive.jpg)

**MITRE mapping.** Alert details record `T1059.001`.

![Wazuh rule 100120 MITRE technique metadata](../evidence/03-mitre-fields.jpg)

**Negative control.** Sysmon records the normal PowerShell command below. The lack of a new `100120` hit was checked separately in the Wazuh search window; that negative search result is **not shown** in this screenshot.

![Sysmon process event confirming the non-encoded PowerShell control command](../evidence/04-negative-control.jpg)
