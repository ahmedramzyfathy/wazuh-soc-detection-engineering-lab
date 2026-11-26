# Lab environment

The tests described here were performed in VMware Workstation using a Windows endpoint monitored by a separate Wazuh server.

| Component | Purpose |
| --- | --- |
| `SOC-WIN-ENDPOINT` | Windows 10 test host with Sysmon and Atomic Red Team |
| `SOC-WAZUH-SERVER` | Wazuh 4.14.10 manager and dashboard; local XML detection rules |
| Wazuh agent | Forward Windows EventChannel logs to the manager |
| Sysmon | Host telemetry: Event ID 1 (Process Create) and Event ID 13 (Registry Value Set) |
| VMware Workstation | Isolated VMs with rollback snapshots |

## Logging lesson

The first Registry Run Key test did not produce Sysmon Event ID 13. The Sysmon configuration showed `No rules installed`. After loading a targeted filter for `CurrentVersion\Run` and `RunOnce`, a repeat test generated Event ID 13 and Wazuh issued an alert. See [case 03](../use-cases/03-registry-runkey-persistence.md).

Local IP addresses and account identifiers are deliberately omitted here; they are not required to explain the detection logic.
