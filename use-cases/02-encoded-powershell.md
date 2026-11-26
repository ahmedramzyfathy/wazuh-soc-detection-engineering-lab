# 02 — Detecting encoded PowerShell execution

**Status:** Live detection observed  
**Date:** 23 November 2026  
**Technique:** `T1059.001` — PowerShell  
**Source:** Sysmon Event ID 1 — Process Create  
**Custom rule:** `100120` / Level 8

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

The validation used a specific Atomic Test sample, not an exhaustive set of PowerShell argument variations. Encoded commands can also be legitimate. Exact XML export and reviewed evidence screenshots are pending for the public portfolio.
