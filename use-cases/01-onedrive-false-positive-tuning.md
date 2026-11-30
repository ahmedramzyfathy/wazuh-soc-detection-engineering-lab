# 01 — Tuning a false-positive explorer.exe alert

**Status:** Observed in lab; original XML and screenshots uploaded  
**Endpoint:** `SOC-WIN-ENDPOINT`  
**Telemetry:** Sysmon Event ID 1 — Process Create  
**Original:** `61640` / Level 12  
**Tuned:** `100110` / Level 5

**Rule XML:** [`soc_lab_tuning.xml`](../rules/soc_lab_tuning.xml) — direct export of the lab rule.

## Investigation

Wazuh raised a level-12 alert for `explorer.exe`. The process data showed OneDrive as its parent and a background OneDrive update command in the parent command line. Rather than turning off the original rule, I scoped a lower-severity rule to the combination of executable path, parent image, and parent command-line context.

Fields examined:

- `image` — Windows `explorer.exe`.
- `parentImage` — OneDrive executable under the user's local profile.
- `parentCommandLine` — a background update invocation.

## Validation

The source alert `61640` was visible in Wazuh. The selected OneDrive event was replayed and the custom `100110` detection was observed at level 5. A separate negative check did not satisfy all tuned conditions.

**Evidence:** Baseline `61640` and tuned `100110` screenshots are linked below.

## Assessment

This was a scoped tuning decision for a known lab context—not a blanket allowlist for `explorer.exe` or OneDrive. Parent-process spoofing and path masquerading remain possible. A reduction in alert **severity** is not evidence of a measured reduction in alert **volume**.

## Follow-up

Re-run a controlled positive/negative rule test transcript after any rule change, and complete a privacy review before public release.


## Evidence screenshots

**Original alert — rule 61640, level 12.** Wazuh identified the process-creation alert before tuning.

![Wazuh alert 61640 before tuning](../evidence/01-baseline-61640.jpg)

**Tuned alert — rule 100110, level 5.** Dashboard view of the matching tuned alert.

![Wazuh tuned alert 100110](../evidence/02-tuned-100110.jpg)
