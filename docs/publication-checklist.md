# Publication readiness — final repository audit

**Reviewed:** 30 November 2026  
**Source:** Private lab repository  
**Decision:** Do **not** change this source repository to Public yet. Prepare a clean, sanitized public export instead.

## Verified

- [x] Four use-case reports and four original XML rule exports exist.
- [x] XML source matches the documented rule IDs: `100110`, `100120`, `100130`, `100140`.
- [x] All 21 currently referenced evidence images are present in the repository.
- [x] Reviewed each saved image visually, not only its filename.
- [x] Mapped MITRE technique IDs `T1059.001`, `T1547.001`, and `T1053.005` to the stated scenarios.
- [x] Reports distinguish tested positive, benign control, and cleanup observations.
- [x] No unsupported detection-coverage or false-positive-reduction percentages are claimed.
- [x] README includes a lab architecture diagram and clear navigation.
- [x] Case 04 captions now describe what each crop actually shows.

## Blocking publication tasks

- [ ] Create **redacted copies** of the evidence for public use; preserve originals in private storage. Images show Windows account/host identifiers, an internal address, and unrelated browser tab titles.
- [ ] Improve a subset of Case 04 crops before public publication: `04-01` shows setup and Atomic output, not the Event 106 result; `04-02` shows a filtered hit count but no rule details; `04-05` omits the validator's result; `04-06` truncates the action path; `04-07` and `04-08` omit expanded event rows. The text captions have been corrected to avoid overclaiming.
- [ ] For the Case 04 cleanup image `04-11`, retain or re-capture the final query after the negative task was deleted. The existing crop includes both the intermediate `STILL EXISTS` state and the later delete command.
- [ ] Where possible, capture a clean rule `100140` event-details view showing the rule ID, level, triggering command line, and timestamp. Avoid claiming a single hit-counter screenshot proves every field.
- [ ] Make a **new public repository from a clean export**, not by switching this source repository to Public. Older image versions remain accessible in Git history even after a normal replacement or deletion.
- [ ] Verify public copies do not reveal personal usernames, device IDs, private addresses, credentials, tokens, personal tabs, or unintended paths, including image metadata.
- [ ] Review the entire clean public repository and its **history**, including removal of upload instructions and unpublished working material.
- [ ] Open the public README and all four use-case pages in an incognito browser; verify images and links render without signing in.
- [ ] Only then post the public repo on LinkedIn.

## Rules and reproducibility notes

The existing XML files were previously exported from the lab manager and checked for structural validity. Case 04 previously passed `wazuh-analysisd -t` and a live positive/negative sample. **This repository audit did not execute a fresh manager-side test.** Re-run validation if rule logic is changed or the rules are redeployed.

The dashboard screenshot evidence is historical lab output. Captions must never imply that an alert-detail field or test result is visible when it is outside the screenshot's crop.

## Publication recommendation

Keep the original repo private as the raw working archive. Publish a sanitized, minimal portfolio repository containing the README, four reports, original reviewed XML, environment diagram, and curated public-safe screenshots. This retains the reproducible technical story without exposing archived lab material.
