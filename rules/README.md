# Verified rule sources — export pending

The lab investigation records three custom rule IDs:

| Rule | Purpose | Observed level |
| --- | --- | --- |
| `100110` | Tune known OneDrive-triggered `explorer.exe` false positive | 5 |
| `100120` | Detect encoded PowerShell command execution | 8 |
| `100130` | Detect Run Key persistence referencing Temp or Downloads | 9 |

**The XML source files are intentionally not included yet.** To avoid publishing reconstructed or stale source, export the active XML directly from `/var/ossec/etc/rules/` on the Wazuh server and review it before committing.

For the Registry rule:

```bash
sudo cat /var/ossec/etc/rules/soc_registry_persistence.xml
sudo /var/ossec/bin/wazuh-analysisd -t
```

Do not upload `ossec.conf`, passwords, API keys, raw unrestricted alert logs, or other machine secrets.
