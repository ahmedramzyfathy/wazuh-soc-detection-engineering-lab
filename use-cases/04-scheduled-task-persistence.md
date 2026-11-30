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

![Windows Event ID 106 confirms the Atomic test registered the spawn task.](../evidence/04-01-windows-event-106.jpg)

*Figure 04.1 — Windows Event ID 106 confirms the Atomic test registered the `spawn` task.*

Sysmon also recorded **Event ID 1** for `schtasks.exe`, including the process command line and the `cmd.exe` parent process.

![Sysmon Event ID 1 records the schtasks.exe command line and process context.](../evidence/04-03-sysmon-commandline.jpg)

*Figure 04.3 — Sysmon Event ID 1 records the `schtasks.exe` command line and process context.*

## 2. Reviewing the default detections

On the Wazuh server, I inspected the installed baseline rule `67014`. It checks for the Microsoft-Windows-TaskScheduler provider and Event ID 106. The event exposed the task name and registering account, but not the executable action path.

![Wazuh rule 67014 captured the Task Scheduler registration at level 3.](../evidence/04-02-wazuh-baseline-67014.jpg)

*Figure 04.2 — Wazuh rule `67014` captured the Task Scheduler registration at level 3.*

A separate Sysmon process search returned `92032` (level 3) and `92004` (level 4). The alert `92032` described suspicious Windows command-shell execution, although the event's `Image` was `schtasks.exe`. Its parent was `cmd.exe`, invoked with `/C`. Checking the XML confirmed that `92032` relies on the **parent process and parent command line**, not on the child process name. This distinction mattered: a general command-shell alert was not a specific scheduled-task detection.

## 3. Custom rule

I created rule **`100140`, level 9**, using `61603` as the parent. Rule `61603` is the installed level-0 Sysmon Event ID 1 classification rule.

![Installed Sysmon process-creation parent rule 61603 inspected before rule creation.](../evidence/04-04-base-rule-61603.jpg)

*Figure 04.4 — Installed Sysmon process-creation parent rule `61603` inspected before rule creation.*

The custom rule checks all of the following in a single process event:

- The process image ends in `schtasks.exe`.
- Its command line contains `/Create`.
- The schedule uses `/SC ONLOGON`.
- The `/TR` action references a user-writable path in the covered `Users\Public`, `AppData\Local\Temp`, or `Downloads` forms.

The rule maps to `T1053.005`. Its XML passed `wazuh-analysisd -t` with exit code `0`, and the Wazuh manager was restarted.

![Custom detection rule 100140 and successful analysisd configuration validation.](../evidence/04-05-custom-rule-100140-validation.jpg)

*Figure 04.5 — Custom detection rule `100140` and successful analysisd configuration validation.*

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

![Windows confirms creation of SOC-LAB-Positive, with an action under C:\Users\Public.](../evidence/04-06-live-positive-task-created.jpg)

*Figure 04.6 — Windows confirms creation of `SOC-LAB-Positive`, with an action under `C:\Users\Public`.*

![Wazuh live positive: custom rule 100140, level 9.](../evidence/04-07-positive-rule-100140.jpg)

*Figure 04.7 — Wazuh live positive: custom rule `100140`, level 9.*

### Negative — passed for the tested sample

After removing the positive task, I created a second task using the same creation command and ONLOGON trigger but with a different action path:

```powershell
schtasks.exe /Create /SC ONLOGON /TN "SOC-LAB-Negative" /TR "C:\Windows\System32\notepad.exe" /F
```

Wazuh generated a second **`67014`, level 3** Task Scheduler registration alert. The event details confirmed `taskName = \SOC-LAB-Negative`. The filtered `100140` view still showed only the earlier positive alert; no additional custom alert appeared in the inspected interval.

![Baseline rule 67014 captures registration events, including the benign control.](../evidence/04-08-negative-baseline-67014.jpg)

*Figure 04.8 — Baseline rule `67014` captures registration events, including the benign control.*

![Task Scheduler event identifies the benign control as SOC-LAB-Negative.](../evidence/04-10-negative-taskname-confirmation.jpg)

*Figure 04.10 — Task Scheduler event identifies the benign control as `SOC-LAB-Negative`.*

![Filtered custom-rule view retains only the earlier positive alert during the observed interval.](../evidence/04-09-negative-no-new-100140.jpg)

*Figure 04.9 — Filtered custom-rule view retains only the earlier positive alert during the observed interval.*

This supports the intended **path distinction in these two test cases**. It is not a measured production false-positive rate.

### Cleanup — passed

I deleted the test tasks and checked for `spawn`, `SOC-LAB-Positive`, and `SOC-LAB-Negative`. The final check returned no remaining tasks. The cleanup was captured on 30 November 2026.

![Final verification shows the lab tasks no longer present.](../evidence/04-11-cleanup-confirmed.jpg)

*Figure 04.11 — Final verification shows the lab tasks no longer present.*

## 5. Observations and limits

The detection deliberately focuses on one command-line pattern. It can miss tasks created through other APIs or tools, alternate quoting or variable-expansion forms, and user-writable locations outside the covered patterns. A task that references a user-writable directory is suspicious context, not automatically malware. A Windows Task Scheduler 106 event provides registration evidence; the action path was obtained from **Sysmon Process Create** in this case.

The meaningful result is a **validated live positive**, a **benign control without a new custom alert**, and **verified cleanup**. Broader detection coverage would require more test cases.

## Evidence register and publication note

The eleven figures are placed beside the steps they support. Filenames and evidence descriptions are indexed in the [evidence register](../evidence/README.md). These are screenshots from the private lab, not external illustrations.

> **Publication note:** These screenshots may include usernames, device names, or internal IP addresses. Review and redact copies before making the repository public. Preserve event fields and rule IDs accurately.
