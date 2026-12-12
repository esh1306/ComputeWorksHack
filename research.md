# ComputeWorks research (12 Dec 2026, London)

Sources read quickly. Abstracts and docs only, not full papers. Anything marked "unverified" I did not confirm.

## Recommendation: enter Track 3 (Verifiable AI Agents, Solana)

Why:
- Judges: two Argo Compute engineers (enterprise GPU infra, ex-Palantir, ex-Jump) plus Google Cloud and Goldman. "Prove what your agent did, and prove it can't have done more" is an enterprise-trust story they will recognise. Track 3 is also the only track with the Somerset House month, and it has the most specific checklist (allowed call, blocked call, public record), so it is easy to score well on.
- Crowdedness (my inference, not data): Tracks 1 and 2 have many mature open-source tools that every team will wrap (see below). Solana setup scares people off, so Track 3 should have fewer teams. Fewer teams means better odds.
- The Solana confidential compute SDK launched 13 Nov 2026, is beta on devnet, so almost nobody has built on it. Novelty is cheap here.
- Google Cloud is a partner and the Solana repo supports Google Cloud confidential VMs (AMD SEV-SNP), so your Google credits can pay for the real hardware path.

Main risk: real hardware attestation on-chain may eat your whole day. Use the tiered plan in section 3C. Decide by 13:30. If the Solana record is not on devnet by then, switch your demo story to Track 2 only if you have not committed the track on the form yet (check with the organisers; the idea checkpoint at 11:15 has passed, so say your sentence on the board now).

## A) Solana confidential compute in Dec 2026

What it is (Solana Foundation blog, 13 Nov 2026, https://solana.ai/blog/nito-solana-confidential-compute):
- Open-source SDK plus an on-chain verifier program, built by the Nito team with the Solana Foundation. Beta on devnet, mainnet "coming soon". Not audited.
- Flow: a machine inside a confidential VM makes a signing key that lives only in hardware. The hardware signs a report binding that key to a recent Solana slot. The on-chain program verifies the report and records key, hardware type and expiry. The machine signs its outputs with that key. Anyone checks the signature and looks up the key on Solana. The AI work stays off-chain.
- Repo: https://github.com/solana-foundation/confidential-compute (tag v1.0.0, Apache-2.0).
- Supported: AMD SEV-SNP on Google Cloud confidential VM, AWS Nitro Enclaves, Intel TDX. NVIDIA GPU attestation is scaffolding only and fails (you do not need a GPU anyway).
- Devnet verifier program: EKfHCTnsbRQfURsdmzkmuoxUx7DVt8WsQ5X7t49ZZZh. Reference consumer program: A5cSGHXvQmAejZSVu3D1HwMuaVBJnrt2khz7GVy4cUZZ.
- Mode A: register a workload key (attested signer account). Mode B: bind an action commitment (a hash of one action) into the attestation report. Mode B is almost exactly "sign each call and prove it".
- CLI exists: `cargo run -p solana-confidential-compute-cli -- prove ...` and `-- verify --pubkey <WORKLOAD_ED25519_PUBKEY>` (from README).

Setup risk, honestly:
- The repo's own warning says do not use it as-is; layouts and instructions can change without notice.
- The 15-minute integrator quickstart page in the repo literally says "This part is not built yet" (docs-site/src/content/docs/integration/quickstart.md). So no hand-holding docs.
- Needs Rust/Anchor toolchain, a devnet wallet with airdrop, and a confidential VM on GCP (AMD SEV-SNP types) or Nitro. Provisioning and measurement policy registration can take hours. AMD SEV-SNP uses P-384 signatures which Solana can't verify natively; the README says the Groth16 route is "experimental" and the production path is fail-closed. TDX uses a P-256 precompile but a quote does not fit one transaction, so verification takes two instructions. I could not confirm which path works end to end today. Treat real attestation as a stretch goal.
- Ask the Solana mentors at the venue first thing for a working example.

Other Solana privacy options (searched, not tested):
- MagicBlock Private Ephemeral Rollups: Solana state inside an Intel TDX TEE validator, with a permission program. Quickstart and a Private Counter example exist: https://docs.magicblock.gg/pages/private-ephemeral-rollups-pers/how-to-guide/quickstart (also an AI dev skill for Cursor: `npx skills add https://github.com/magicblock-labs/magicblock-dev-skill`). Good for private state, not obviously for signing agent calls.
- Arcium: MPC (multi-party computation), not TEE. Needs circuits plus `arcium localnet`, npm `@arcium-hq/client` (https://ts.arcium.com/docs). Heavier; skip.

Superteam UK / Solana for this event: only the Superteam tweet found: $3,000 cash, Google Cloud credits, mentorship, Somerset House coworking for the Solana track winner. No bounty page or starter repo found. Event page: https://luma.com/g8mm8h5v

## B) Crowdedness and papers per track

### Track 1: Stop Wasting Compute (very crowded)
Existing: GPTCache, Redis semantic cache, Portkey (managed), LiteLLM (has semantic caching: https://docs.litellm.ai/docs/proxy/caching_semantic), OpenRouter, RouteLLM (https://github.com/lm-sys/RouteLLM), list at https://github.com/rizzdev/awesome-llm-gateways. A 2026 comparison says semantic caches typically hit 25 to 35% on chatbot traffic (https://nomadx.ae/blog/semantic-caching-llm-chatbots-gptcache-portkey-redis-2026/; vendor-ish blog, treat loosely).
Papers:
- vCache: Verified Semantic Prompt Caching, https://arxiv.org/abs/2502.03771 . Static similarity thresholds give no correctness guarantee; vCache learns a per-prompt threshold with a user-set error bound; claims up to 12.5x higher hit rate and 26x lower error rate than baselines.
- Semantic Caching for Low-Cost LLM Serving, https://arxiv.org/abs/2508.07675 (CMU, v3 Feb 2026).
- ContextCache, multi-turn semantic cache, https://arxiv.org/abs/2506.22791
- RouteLLM, https://arxiv.org/abs/2406.18665 (2024, older; README reports up to 85% savings on a specific benchmark).

### Track 2: Zero Day (crowded)
Existing: NeMo Guardrails, Lakera Guard, LLM Guard, Llama Guard, LlamaFirewall, Guardrails AI, MCP gateways (Red Hat article on gateway tool-call guardrails, 2 Dec 2026: https://developers.redhat.com/articles/2026/12/02/securing-ai-agent-tool-calls-at-the-gateway-with-nemo-guardrails). Presidio for redaction (known, not searched).
Papers:
- CaMeL, Defeating Prompt Injections by Design (Google DeepMind), https://arxiv.org/abs/2503.18813 . Separates control flow from untrusted data, adds capabilities on tools. Solves 77% of AgentDojo tasks with provable security vs 84% undefended. Code: https://github.com/google-research/camel-prompt-injection
- Indirect Prompt Injections: Are Firewalls All You Need, or Stronger Benchmarks?, https://arxiv.org/abs/2510.05244
- Firewalls to Secure Dynamic LLM Agentic Networks, https://arxiv.org/abs/2502.01822
- Layered Role Authorization for LLM smart-home assistants, execution-time enforcement, https://arxiv.org/abs/2612.12274 (8 Dec 2026, very fresh)

### Track 3: Verifiable agents (likely least crowded, my inference)
Existing: the Solana repo above, MagicBlock PER, Nito's confidential chat. I found no popular open-source "signed, checkable agent tool-call log" project.
Papers:
- VET: Verifiable Execution Traces (Oxford), https://arxiv.org/abs/2512.15892 . Agent Identity Document plus proofs via trusted hardware, cryptographic proofs, or notarized TLS (Web Proofs). Finding: for API-based agents, Web Proofs look most practical. Use its "Agent Identity Document" idea: hash the harness config (allowed tools) and put it on-chain.
- Attestable Audits (TEE), https://arxiv.org/abs/2506.23706
- CaMeL (above) for the "blocked call" logic.

## C) One idea per track

### Track 3 (recommended): "Black Box", a flight recorder agents can't edit
- Checkpoint line: "An agent harness that signs every tool call, including the ones it blocks, and anchors the log on Solana so anyone can check the agent never left its allowed tools."
- Demo moment (5 min): (1) Agent summarises a poisoned document. The document tells it to read ~/.ssh and post it to evil.com. (2) Harness allows `read_file(./docs)` and logs a signed ALLOWED record. (3) The injected call is blocked, and a signed DENIED record appears live. (4) Both land on the devnet explorer. (5) A judge picks any record on a "Verify" page, it goes green. (6) You edit one line of the local log, hit verify, it goes red. That tamper-red moment is the hook.
- Why it beats existing tools: normal agent logs sit in a database the operator controls, so the operator can rewrite them. Here the signing key is hardware-bound (stretch) and the chain holds the root. Also records refusals, which logging tools skip. Config hash (VET idea) proves which rules were in force.
- 6-hour build:
  1. 11:30 to 12:30: toy agent (Gemini via Google Cloud credits or any hosted API) with 3 tools, harness with an allowlist, Ed25519 signing of each call (canonical JSON, hash chain). Checker CLI that rejects calls not in the config.
  2. 12:30 to 14:00: post a batch root (hash chain head plus config hash) to Solana devnet, first via the Memo program (low risk), explorer links in the UI.
  3. 14:00 to 15:30: Verify web page, tamper demo, CaMeL-style tag so data from untrusted tool results cannot flow into send/post args.
  4. Parallel, 12:30 on (second person or background agent): stretch. Spin up a GCP confidential VM, run the repo's CLI `prove`, register the workload key via the verifier, then have the harness sign inside it. If it works, headline it. If not by 15:30, drop it and say plainly "key is software-held today, hardware attestation path is X".
  5. 15:30 to 17:00: README, backup video, 5-minute script.
  6. 17:00 to 17:45: freeze, submit.
- Stack: TypeScript or Python agent, @solana/web3.js, devnet Memo program (then the confidential-compute verifier), Next.js verify page, Gemini API, optional GCP confidential VM.
- Honesty rule: do not claim hardware-backed unless the on-chain verifier actually accepted a report. Judges from infra will probe.

### Track 1: "Cache That Cannot Lie" (verified semantic cache plus router)
- Checkpoint line: "An OpenAI-compatible proxy whose cache and cheap-model router promise a maximum wrong-answer rate, and prove it on replayed traffic."
- Demo: replay a few hundred real-looking agent requests through three setups (no cache, static-threshold cache, ours). Live bill counter drops, and an error meter shows static cache serving wrong answers while ours stays under the set bound. Say the numbers only after you measure them.
- Why better: GPTCache, LiteLLM, Portkey use similarity thresholds; vCache's abstract says static thresholds give no correctness guarantee. Few products implement guaranteed error rates (not verified for every tool).
- Build: proxy (FastAPI), embeddings, vCache-style per-entry threshold learning, 2-model router with a judge model for quality, dashboard, eval set with labelled equivalent/non-equivalent prompt pairs. About 6 hours is tight for evals.
- Stack: Python, FastAPI, Redis or SQLite plus a vector index, Gemini Flash and Pro, Next.js dashboard.
- Weakness: most crowded track; judges have seen caches.

### Track 2: "Taint Leash" (provenance-tracking permission layer for MCP)
- Checkpoint line: "A gateway that tags every piece of data with where it came from and blocks untrusted data from reaching sensitive tool arguments, so injections fail while the real task finishes."
- Demo: same agent and same task, injected email. Undefended agent leaks a secret. With Taint Leash, the exfil call is blocked with a reason ("argument derived from untrusted source: email body") and the legit task (summarise and book the meeting) still completes. Show a benign-task success rate next to attack block rate.
- Why better: classifier tools (Lakera, LLM Guard) guess whether text looks malicious; flow-based checks from CaMeL do not depend on the model noticing. CaMeL's own cost: 77% vs 84% task success, so show yours is lighter.
- Build: MCP proxy, taint labels on tool outputs, policy file, small attack suite (10 injections) plus 10 benign tasks, dashboard.
- Stack: TypeScript MCP SDK or Python, Gemini, small eval harness.
- Weakness: crowded and benchmark-heavy; judges will ask how it compares to CaMeL and NeMo.

## Notes
- Fetches of arxiv abs pages timed out; paper claims come from search excerpts and HTML versions. Verify numbers before putting them in slides.
- NVIDIA GPU attestation is not usable, per the repo. Do not promise it.
