# Validation notes

**Last reviewed:** 30 November 2026

This page records what the repository documents, what was re-checked in the final review, and the known limits of the evidence.

## Checked in the final review

- The four use-case reports and four XML rule exports exist, and the rule IDs in the XML (`100110`, `100120`, `100130`, `100140`) match the reports.
- All four XML files are well-formed.
- All 21 screenshots in `evidence/` are present and referenced from the use-case pages, and all relative links resolve.
- Each screenshot was viewed and compared with its caption. Captions describe only what is visible in the image.
- MITRE IDs `T1059.001`, `T1547.001` and `T1053.005` match the stated scenarios.
- No passwords, API keys, tokens or private keys were found in the files or the git history. Screenshots show lab hostnames, a private lab IP address and a local Windows account name; these are lab identifiers, not credentials.
- No detection-coverage or false-positive-reduction percentages are claimed.

## Not re-run

The XML files were exported from the lab manager. Case 04 previously passed `wazuh-analysisd -t` and a live positive/negative sample. The final review did **not** execute a fresh manager-side test. Re-run validation if rule logic changes or the rules are redeployed.

## Evidence limits

The screenshots are historical lab output, and several are tight crops of dashboard searches. They show a query and hit count rather than expanded alert rows.

| Evidence | Limit |
| --- | --- |
| Case 01 negative check | Described in text only; no screenshot |
| Case 02 negative control | Sysmon event shown; the absence of a new `100120` alert was checked in Wazuh but not captured |
| `04-01` | Shows setup and Atomic output; the Event 106 result is in `04-03` |
| `04-02` | Filtered hit count; rule ID and level not visible |
| `04-05` | Rule XML written on the manager; validator exit code not visible |
| `04-06` | Task action path truncated at the right edge |
| `04-07`, `04-08` | Query and hit count; expanded event rows not shown |
| `04-11` | Includes the intermediate `STILL EXISTS` state before the final delete |

The use-case captions state these limits where they apply.

## Privacy note

The screenshots are unedited lab captures. Some show a local Windows account name, lab hostnames, a private lab IP address or browser tabs. The git history contains the same images and no credentials. Do not publish `ossec.conf`, server secrets or raw alert archives alongside this project.
