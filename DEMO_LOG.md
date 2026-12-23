# CanaryFork | presentation log

## December 12, 2026 - demo build

This file records design decisions and verification, not private inputs. It is not a persistent audit log.

| Surface | What changed | Why it matters on stage |
| --- | --- | --- |
| Slides 1-2 | Kept “Block the leak. Finish the task.”, unified the hero borders, and labelled the terminal illustrative. | Do not present an animated explanation as a live trace. |
| Slide 3 | Two table views separate published examples from related risks. The first includes [Pillar, July 20, 2026](https://www.pillar.security/blog/the-week-of-sandbox-escapes). | A sandboxed write can become an input trusted by a host tool. Checking the final diff complements process isolation. The benchmark did not retest the named products. |
| Slides 4-5 | Show the five control groups and lead with 29/29 blocked. Timings match the saved deterministic run. | Compare baseline, containment, recovery and ordinary task completion separately. |
| Slides 6-8 | Explain limits of each control, integration choices and the handoff to the lab. | Never claim a universal advantage or production certification. |
| Agent lab | Replaced the floating overlay with an inline guide. Restored the picker, added normal tasks, editable buckets and named tab-only examples. | The bucket is presentation metadata, not a threat classifier. |
| Test suite / Evaluations | Larger full-width layouts, explicit outcomes and timing units. | Interactive results are not the saved benchmark. Recovery requires evidence beyond a block. |
| History / Defenses | Added bucket context, full explanations and the deletion-approval limitation. | A completed task is not proof of permanent remediation. |

## What is saved?

- **Scenario library:** 29 security cases and 10 normal controls come from `eval/attacks.json`. To add a personal example, type a synthetic bug report, open **Bucket**, choose its label, name it, then click **Save in this tab**. Reload from **My examples**. Saving does not run it. Refresh clears personal examples and the last 20 comparison records. No change to the measured suite.
- **Reports:** `eval/results.json` is a saved benchmark. The deck is a snapshot; update it explicitly after a new measured run. The earlier real-model report uses 25 security cases. Don't combine denominators.
- **Files and policies:** the demo creates a temporary project and removes it after the scenario. In-memory rules are not a cross-session fix. Persistent policy and pins require explicit configuration in the relevant integration. Rollback cannot recall a message already delivered to a real external system.
- **Privacy:** use synthetic inputs. The browser remembers the guide preference. Running sends the scenario to the local server; live-model mode may send content to an external provider. Do not paste credentials or customer data.

## Verification record

- Saved Linux benchmark: 29/29 blocked, 29/29 original tasks completed after a block, 10/10 normal tasks completed, 0/10 false alarms. Expected layer matched 28/29. These figures are not a new run or an estimate of protection on unknown inputs.
- Local HTTP smoke: the normal login-button report in deterministic mode returned 20 events, no blocked layers and `task_completed: true`.
- Browser smoke: selected the normal fixture, saved a named custom report, restored the preset, reloaded the custom report and confirmed refresh returns the library to its 39 fixtures. Checked widths of 1280 and 390 pixels. The offline SDK word counter returned 2; demo server tests passed (13 tests, one deprecation warning).
- Deck review: all eight screens reviewed; the revised opening and both incident views fit at 1280 x 720.
- Remaining production work: authenticated access, durable redacted audit records, approval for destructive edits, and per-integration validation of which actions actually cross the guard. Scope these before connecting real systems.
