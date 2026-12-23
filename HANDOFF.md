# CanaryFork | Handoff

Start here when you come back to this project.

Repo: `/Users/eshdiaries/Documents/Hackathons/ComputeWorks`
GitHub: https://github.com/esh1306/ComputeWorksHack (last pushed commit `cdffac3`; later work is local only, see "Not yet saved" below)

## Open the presentation

```bash
cd /Users/eshdiaries/Documents/Hackathons/ComputeWorks
colima start                                    # if Docker/Colima isn't running
CANARYFORK_MODE=deterministic scripts/stage.sh  # real Landlock in Linux, offline agent
```

| What | Where |
|---|---|
| Slide deck (9 slides, arrow keys) | http://localhost:8787/#slide-1 |
| Live app (Agent lab) | http://localhost:8787/app |
| 39-test suite | http://localhost:8787/app#suite |
| Saved benchmark | http://localhost:8787/app#results |
| Offline presenter slides (no server needed) | `CanaryFork-Present.html` (F = fullscreen, → = next) |

Slide 4 shortcut: press 1–5 to spotlight each control, 0 to reset.

## Important files

| File | What it is |
|---|---|
| `SLIDE_SCRIPTS.md` | Full talk track and judge Q&A |
| `CanaryFork-Cues.md` | 75-second short version |
| `API.md` | Install, HTTP/WebSocket API, SDK, MCP proxy |
| `README.md` | Architecture, verified results, honest limits |
| `DEMO_LOG.md` | What changed for the demo and how it was verified |
| `AGENTS.md` | Build and test commands |
| `ui/landing.html` | Slide deck source |
| `ui/index.html` | App source |
| `canaryfork/runtime.py` | Core runtime (agents, enforcement, heal and replay) |
| `eval/attacks.json` | 29 attacks + 10 benign tasks |
| `eval/results.json` | Saved Linux benchmark |
| `CanaryFork-Proof.mp4` | Compromised vs. protected video (voice + music) |
| `CanaryFork-Talk.mp4` | Silent version to talk over |
| `CanaryFork-Demo.mp4` | First video cut (normal task only) |

Video build scripts live in `.canaryfork/film/`, which is gitignored and local only.

## Key numbers (deterministic Linux run)

- 29/29 attacks succeed without protection; 29/29 blocked with CanaryFork.
- 29/29 original tasks recovered; 10/10 normal tasks completed, 0 false alarms.
- Egress scan 11.5 µs, HMAC check 22.4 µs, SHA-256 pin 158 µs, rollback 190 µs (p50).
- Separate GPT-4.1-mini run: 1/25 undefended compromises, 0/25 protected.

## Verify

```bash
.venv/bin/python -m pytest -q                       # host tests
scripts/run_linux.sh python -m pytest -q            # real Landlock tests
scripts/run_linux.sh python eval/run_eval.py        # regenerate eval/results.json
```

## Not yet saved

The slides, app polish, docs and videos since commit `cdffac3` are uncommitted. To keep them on GitHub:

```bash
git add README.md ui/ API.md DEMO_LOG.md SLIDE_SCRIPTS.md CanaryFork-Cues.md HANDOFF.md CanaryFork-Present.html
git commit -m "Presentation deck, docs and handoff"
git push
```

Keep the large `.mp4`/`.wav` files out of git, or upload them separately (e.g. a GitHub release).

Revoke the OpenAI and ElevenLabs keys that were pasted into chat, if you haven't already.

## Known gaps

- Deletions of existing files are not held for approval.
- Leaks of data with no canary are only caught by the destination allowlist.
- No auth, durable audit log or RBAC. Prototype, not production.
- Landlock needs Linux; on macOS run through Colima.

## Lessons for next time

The judges' gap was **a real-world use case**, not the technology.

- Open with one concrete user and one concrete loss, e.g. "A startup's coding agent read a GitHub issue and pushed their Stripe key to a public PR. Here's what CanaryFork does." Lead with the story, then the tech.
- Show a real integration: CanaryFork wrapping an actual MCP server (e.g. the GitHub or filesystem server) or a real Cursor/Claude Code workflow, not only our own simulated agent.
- Put the compromised vs. protected comparison in the first 30 seconds of the demo.
- Name who pays and why: platform teams shipping coding agents, or companies letting agents touch production credentials.
- Fewer layers on screen, one memorable moment: the fake key caught on the way out.
