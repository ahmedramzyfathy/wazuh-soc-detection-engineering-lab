# 04 — Scheduled Task creation from a user-writable path

**Status:** Positive and negative live tests passed; cleanup verified  
**Tested:** 28–30 November 2026  
**MITRE ATT&CK:** `T1053.005` — Scheduled Task  
**Endpoint:** `SOC-WIN-ENDPOINT` / Windows 10  
**Telemetry:** Task Scheduler Operational Event ID 106; Sysmon Event ID 1  
**Wazuh baseline:** `67014` (level 3); process alerts `92032` and `92004`  
**Custom rule:** `100140` (level 9), chained to Sysmon rule `61603`

**Rule XML:** [`soc_scheduled_task.xml`](../rules/soc_scheduled_task.xml) — direct export of the lab rule.

## Objective

Detect a scheduled task created with `schtasks.exe` that is configured to run at user logon and points to an executable under a user-writable directory. The intention was to distinguish a narrower persistence-related pattern from routine task registration, not to classify every scheduled task as malicious.

This was a controlled lab exercise. No malware was installed or executed. The positive test used a **nonexistent executable path**.

## 1. Establishing the telemetry

I started with Atomic Red Team `T1053.005-2`, which creates a one-time task called `spawn` using `schtasks.exe`. Before executing the test, I checked the task name and inspected the command and cleanup details.

The Task Scheduler Operational channel was initially disabled. I enabled it, added the channel to the Windows Wazuh agent's `ossec.conf`, verified the XML, and restarted the agent. The service returned `Running`.

The atomic test created `spawn` successfully (exit code 0). Windows logged **Task Scheduler Event ID 106**, and Wazuh reported rule **`67014`, level 3**. The test displayed a warning because the one-time scheduled start time was already in the past. Therefore, the event proves **task registration**, not task execution.

Sysmon also recorded **Event ID 1** for `schtasks.exe`, including the process command line and the `cmd.exe` parent process.

## 2. Reviewing the default detections

On the Wazuh server, I inspected the installed baseline rule `67014`. It checks for the Microsoft-Windows-TaskScheduler provider and Event ID 106. The event exposed the task name and registering account, but not the executable action path.

A separate Sysmon process search returned `92032` (level 3) and `92004` (level 4). The alert `92032` described suspicious Windows command-shell execution, although the event's `Image` was `schtasks.exe`. Its parent was `cmd.exe`, invoked with `/C`. Checking the XML confirmed that `92032` relies on the **parent process and parent command line**, not on the child process name. This distinction mattered: a general command-shell alert was not a specific scheduled-task detection.

## 3. Custom rule

I created rule **`100140`, level 9**, using `61603` as the parent. Rule `61603` is the installed level-0 Sysmon Event ID 1 classification rule.

The custom rule checks all of the following in a single process event:

- The process image ends in `schtasks.exe`.
- Its command line contains `/Create`.
- The schedule uses `/SC ONLOGON`.
- The `/TR` action references a user-writable path in the covered `Users\Public`, `AppData\Local\Temp`, or `Downloads` forms.

The rule maps to `T1053.005`. Its XML passed `wazuh-analysisd -t` with exit code `0`, and the Wazuh manager was restarted.

**Rule source:** [`soc_scheduled_task.xml`](../rules/soc_scheduled_task.xml) was exported directly from the manager's custom rules directory. This documented sample is the unchanged lab version.

### Test harness issue

An initial attempt to feed a synthetic JSON event into `wazuh-logtest` completed pre-decoding and decoded the input using the generic `json` decoder, but did not produce the expected rule-match phase. That sample was **not** counted as a passing rule test. I proceeded with actual Windows telemetry through the agent rather than changing the installed baseline rules to fit the synthetic input.

## 4. Live validation

### Positive — passed

A test task was created with this command:

```powershell
schtasks.exe /Create /SC ONLOGON /TN "SOC-LAB-Positive" /TR "C:\Users\Public\SOC-Lab-Test.exe" /F
```

Windows reported successful task creation. Wazuh produced **rule `100140`, level 9**, on 30 November 2026 at about **12:16 local time**. This is evidence that the configured detection matched the command that created the task; it does not prove the referenced executable ran.

### Negative — passed for the tested sample

After removing the positive task, I created a second task using the same creation command and ONLOGON trigger but with a different action path:

```powershell
schtasks.exe /Create /SC ONLOGON /TN "SOC-LAB-Negative" /TR "C:\Windows\System32\notepad.exe" /F
```

Wazuh generated a second **`67014`, level 3** Task Scheduler registration alert. The event details confirmed `taskName = \SOC-LAB-Negative`. The filtered `100140` view still showed only the earlier positive alert; no additional custom alert appeared in the inspected interval.

This supports the intended **path distinction in these two test cases**. It is not a measured production false-positive rate.

### Cleanup — passed

I deleted the test tasks and checked for `spawn`, `SOC-LAB-Positive`, and `SOC-LAB-Negative`. The final check returned no remaining tasks. The cleanup was captured on 30 November 2026.

## 5. Observations and limits

The detection deliberately focuses on one command-line pattern. It can miss tasks created through other APIs or tools, alternate quoting or variable-expansion forms, and user-writable locations outside the covered patterns. A task that references a user-writable directory is suspicious context, not automatically malware. A Windows Task Scheduler 106 event provides registration evidence; the action path was obtained from **Sysmon Process Create** in this case.

The meaningful result is a **validated live positive**, a **benign control without a new custom alert**, and **verified cleanup**. Broader detection coverage would require more test cases.

## Evidence — screenshots from the lab

All figures below are screenshots from the Windows VM and the Wazuh investigation. The source filenames are preserved in the [evidence register](../evidence/README.md).

### Initial event and baseline

The initial Atomic test created `spawn`. Task Scheduler Event ID 106 confirms registration; Wazuh rule `67014` emitted a level-3 alert.

![Windows Task Scheduler Event ID 106 after the Atomic test](../evidence/04-01-windows-event-106.jpg)

![Wazuh baseline rule 67014 for Task Scheduler registration](../evidence/04-02-wazuh-baseline-67014.jpg)

Sysmon Event ID 1 includes the actual `schtasks.exe` command line, which the Task Scheduler registration event itself did not provide.

![Sysmon process creation and schtasks command line](../evidence/04-03-sysmon-commandline.jpg)

### Rule analysis and configuration validation

The installed base rule `61603` covers Sysmon Process Create events. The custom rule adds the targeted command-line conditions and passes the analysis daemon's configuration test.

[Inspect the original Sysmon rule 61603 screenshot](../evidence/04-04-base-rule-61603.jpg)

![Custom scheduled-task rule 100140 and configuration validation](../evidence/04-05-custom-rule-100140-validation.jpg)

### Live positive validation

The ONLOGON task referenced a nonexistent executable under `C:\Users\Public`. Wazuh generated a level-9 alert under `100140`.

[Inspect the Windows positive task-creation result](../evidence/04-06-live-positive-task-created.jpg)

![Wazuh custom rule 100140 live positive alert](../evidence/04-07-positive-rule-100140.jpg)

### Negative control

A second ONLOGON task referenced `C:\Windows\System32\notepad.exe`. Registration produced a baseline level-3 Task Scheduler alert, while the custom rule view showed no new `100140` alert in the checked time window.

![Wazuh baseline alerts for both task registrations](../evidence/04-08-negative-baseline-67014.jpg)

![Wazuh custom rule view retaining only the earlier positive alert](../evidence/04-09-negative-no-new-100140.jpg)

[Inspect the negative task name confirmed in Event ID 106](../evidence/04-10-negative-taskname-confirmation.jpg)

### Cleanup

The `spawn`, positive and negative test tasks were no longer present following removal.

![Final cleanup and task absence verification](../evidence/04-11-cleanup-confirmed.jpg)

> **Publication note:** These are private-lab screenshots and may show usernames, device names, or internal IP addresses. Review and redact copies before changing repository visibility; retain evidence fields and rule IDs accurately.

