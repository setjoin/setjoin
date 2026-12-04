# Google 2026 Recursive Self-Improvement (RSI) Papers: Lessons for Setjoin's Engineering Harness and Agent Access Door

- **Date:** 2026-12-04
- **Branch / Context:** `feat/agent-access-door-718` — [ARCH-039](../adr/ARCH-039-agent-access-door.md) (`#148`, `#719`–`#723`), DOX context rails, and verification harness
- **Primary Sources Verified:**
  1. **GUARD** — *GUARD: Stabilizing Recursive Self-Improvement with Regret Guidance* ([arXiv:2611.23476](https://arxiv.org/abs/2611.23476), Nov 2026)
  2. **SIM** — *Self-Improvement Memory Enables Continual Recursive Self-Improvement* ([arXiv:2611.18856](https://arxiv.org/abs/2611.18856), Nov 2026)
  3. **Harness²** — *Harness²: Recursive Agent Harnessing for an Open World* ([arXiv:2610.14224](https://arxiv.org/abs/2610.14224), Oct 2026)
  4. **RRSI** — *RRSI: Regularized Recursive Self-Improvement of Agent Harnesses* ([arXiv:2609.24972](https://arxiv.org/abs/2609.24972), Sep 2026)
  5. **Dream-RSI** — *Dream-RSI: Recursive Self-Improvement through Evolving Worlds* ([arXiv:2609.14858](https://arxiv.org/abs/2609.14858), Sep 2026)
  6. **AlphaEvolve (Precursor)** — *AlphaEvolve: A coding agent for scientific and algorithmic discovery* ([arXiv:2506.13131](https://arxiv.org/abs/2506.13131), Jun 2025; [google-deepmind/alphaevolve](https://github.com/google-deepmind/alphaevolve))

---

## Executive Summary

1. **Google's 2026 RSI wave replaces weight-mutating self-improvement with *governed, regularized, memory-backed harness evolution* around frozen base models.** Across all five Sep–Nov 2026 papers (`Dream-RSI`, `RRSI`, `Harness²`, `SIM`, `GUARD`), the base model stays frozen while the outer *harness* (system prompts, guardrails, tool schemas, memory, scripts, skills, and subagent orchestration) evolves under strict gating, regularization, and offline replay. This maps directly onto Setjoin's dual surface: (a) how coding agents build and verify Setjoin ([AGENTS.md](../../AGENTS.md), [subagent-workflow.md](../agents/subagent-workflow.md)), and (b) how Setjoin exposes user mail, calendar, drive, and chat to external agents via [ARCH-039](../adr/ARCH-039-agent-access-door.md).
2. **Unregularized harness edits overfit, bloat token budgets, and silently regress mastered invariants.** `RRSI` shows unregularized prompt/harness accumulation memorizes training cases and balloons context cost; `GUARD` shows scalar-score reflection conflates unsolved tasks with newly broken rules ("hurt" criteria). Setjoin already prevents unbounded rail growth via [check-agent-context-budget.py](../../scripts/guards/check-agent-context-budget.py) (`10,000 / 16,000 / 32,000` bytes) and sound-over-cheap graduation ([CONTEXT.md](../../CONTEXT.md#sound-guard-vs-cheap-guard)), and can adopt `RRSI` pruning + `GUARD` directional regret (`Soft-HURT` gating) without adding ceremony.
3. **Evolving a harness across model or workload transitions requires an out-of-context *Optimizer Rationale Ledger* (`SIM`), not just final prose rules.** When policy models or suites shift (e.g., Claude, Codex, Gemini), passing only the final `AGENTS.md` or `SKILL.md` strips *why* an instruction exists and *what failure class* it prevented. Separating hot runtime rails from an off-context rationale ledger stops zombie workarounds and cross-model regressions.
4. **Offline replay simulators (`Dream-RSI`) eliminate expensive trial-and-error loops before hitting live databases, CI runners, or MCP hosts.** Replaying accumulated review defects, planted-violation guard fixtures, and deterministic `mcp::handle_jsonrpc` + `framing.rs` injection corpora lets Setjoin evaluate `AGENTS.md`, guards, and the upcoming Slice S3 `setjoin-agent` `SKILL.md` off-policy at near-zero cost.
5. **Security boundary: Setjoin must explicitly *reject* online autonomous self-editing inside `ProtocolSurface::Agent` and `setjoind`.** Naive open-world reflection (`Harness²` / persistent skill distillation) inside a customer-facing agent access door turns indirect prompt injection in inbound email, `.ics` invites, Drive files, or `Federated DM` / `Federated room` traffic into durable memory pollution. Setjoin's existing invariants—frozen test-time harness, out-of-band `PendingAgentAction` confirmation, `ProtocolSurface::Http` step-up for `AgentGrant` changes, and `setjoin-updater` Manifest v2 binary immutability—are load-bearing defenses that RSI must never erode.

---

## 0. Current Setjoin Baseline (`c:\Setjoin`)

Setjoin already implements several structural precursors to Google's 2026 harness-RSI discipline across both its **Engineering Harness** (Track A) and its **Product Agent Surface** (Track B), alongside clear gaps where the papers offer immediate leverage.

| Axis | Component / Mechanism | Current Implementation & Verified Source | RSI Alignment & Remaining Gap |
|---|---|---|---|
| **Track A: Hot Context Bounds** | DOX rail hierarchy & byte budgets | Root `AGENTS.md` ≤10,000 B, child `AGENTS.md` ≤16,000 B, root→leaf chain ≤32,000 B enforced across live and untracked rails ([AGENTS.md](../../AGENTS.md#dox-contract), [check-agent-context-budget.py](../../scripts/guards/check-agent-context-budget.py) lines 8–85, [check-agent-docs.sh](../../scripts/guards/check-agent-docs.sh) lines 49–63) | Prevents unbounded prompt bloat (`RRSI` spirit), **gap:** no automated critic/pruner tracking rule age, cross-model necessity, or retirement triggers (`SIM` / `RRSI`) |
| **Track A: Sound vs. Cheap Enforcement** | Compile-time capability types & self-tested guards | `ScopedTx` capability transactions ([CONTEXT.md](../../CONTEXT.md#scopedtx-capability-transactions)), `TxFactory` / sealed `AgentPrincipal` (`server/crates/domains/agent/DOX.md` lines 17–21), `79` `scripts/guards/check-*.sh` guards with `29` companion `*-selftest.sh` + `39` inline `--self-test`/`-selftest` scripts auto-discovered by [run-guards.sh](../../scripts/run-guards.sh) lines 6–155 | Directly parallels graduating prose warnings into un-bypassable structural checks (`RRSI` / `CONTEXT.md`), **gap:** workflow prose still carries global rules without explicit path preconditions (`GUARD`) |
| **Track A: Anti-Regression Pinning** | Result-bound test registry & review taxonomy | [feature-test-contracts.json](../verification/feature-test-contracts.json) (`enforced` exact-case bindings), [required-test-evidence.json](../verification/required-test-evidence.json) (41 pinned evidence IDs / 22 requirements preventing silent deletion), `INTRODUCED` vs. `PRE-EXISTING` review labels + 2-cycle stop rule ([subagent-workflow.md](../agents/subagent-workflow.md) lines 21, 46–48), [AI_ASSISTED_TESTING.md](../standards/AI_ASSISTED_TESTING.md) lines 135–194 | Pins mastered behaviors (`GUARD`), **gap:** no structured pre-execution atomic checklist split (sandbox-verifiable vs. trace-semantic) or unified `Soft-HURT` gate across doc/skill/guard edits |
| **Track A: Isolated Exploration** | Disjoint worktrees & parity oracles | Windows junction-safe worktree helper [wt.ps1](../../scripts/dev/wt.ps1) lines 1–96, fresh read-only review sessions ([subagent-workflow.md](../agents/subagent-workflow.md) lines 11–12, 44), Go-free parity oracle guard [check-gofree-oracle-adequacy.py](../../scripts/guards/check-gofree-oracle-adequacy.py) | Enables bounded parallel probing (`Harness²`) and historical trace verification (`Dream-RSI`), **gap:** historical review defects (`#639`–`#666`) and CI failures are not packaged into an offline replay simulator |
| **Track B: Agent Identity & Admission** | `PolicyGate`, `AgentGrant`, step-up minting | `ProtocolSurface::Agent` on `setjoind` `http` subsystem; `AgentGrant` (`sub` = user, `act` = `{ grant_id, client_id }`, 30d default / 90d max / 14d idle); `sja_...` SHA-256 hashed tokens (`lib.rs:75-86`); OAuth 2.1 + PKCE `S256` + RFC 8707 + SSRF-hardened CIMD (`DOX.md:5-6`); step-up-only create/widen on `ProtocolSurface::Http` (`grants.rs:73-237`); `AdminPrincipal` unreachable (`DOX.md:20`) | Eliminates user impersonation and open DCR; default-OFF behind `feature.agent_access` (`lib.rs:149-158`, [PROGRAM_STATUS.md](../agents/PROGRAM_STATUS.md) line 13) |
| **Track B: Coarse Tool Surface & Framing** | Metadata-first MCP & untrusted-content envelope | Currently `14` tools in `mcp.rs:699-992` (`agent_who_am_i`, `mail_search`, `mail_get_thread`, `calendar_list`, `calendar_get`, `calendar_freebusy`, `drive_search`, `drive_read_text`, `chat_list_channels`, `chat_read_messages`, `mail_upsert_draft`, `mail_organize`, `calendar_propose_mutate`, `drive_write_draft`) with `readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint`; `framing.rs:6-284` enforces 25 items/list, 64 KiB/item, 256 KiB/response, HTML/script/bidi/zero-width stripping, S/MIME redaction, `[EXTERNAL FEDERATED]` framing | Clean coarse surface (`RRSI` token efficiency) and strong injection framing, **gap:** Slice S2 (`PendingAgentAction` `-32042` + `*:act` tools) and Slice S3 (`clients/rust/` `setjoin-agent` CLI + `<500`-line `SKILL.md`) are pending ([ARCH-039](../adr/ARCH-039-agent-access-door.md) lines 71–74) and lack a cross-model offline MCP replay harness |

---

## 1. Deep-Dive on the 5 Google RSI Papers (Sep–Nov 2026) + `AlphaEvolve` Precursor

### 1.1 `Dream-RSI` — *Recursive Self-Improvement through Evolving Worlds* ([arXiv:2609.14858](https://arxiv.org/abs/2609.14858))

- **Metadata:** Submitted Sep 14, 2026 (updated Oct 6, 2026). Authors: Tong Zheng, Xidong Wu, Zheng Zhang, Zhankui He, Chaoyi Zhang, Benjamin Coleman, Ruoqiao Wei, Di Bai, Haolin Liu, Rui Liu, Xue Wang, Yue Zhuan, Wang-Cheng Kang, Renkai Xiang, Heng Huang, Xinwu Cheng, Yunsong Guo (Google, Google DeepMind, University of Maryland, University of Virginia).
- **Problem:** Static exploration strategies fail to scale as search spaces grow, while online exploration-policy optimization suffers from high-latency, expensive long-horizon rollouts.
- **Mechanism ("Dreaming" in Replay Simulators):** `Dream-RSI` keeps the base code-generating agent fixed and adds a lightweight orchestration layer that makes exploration explicit and programmable. Every online discovery attempt logs its trajectory and verifier scores into an expanding history tree. `Dream-RSI` converts that accumulated history into an offline **replay simulator** ("evolving world") over the realized search space. Candidate exploration policies "dream" inside the simulator—receiving immediate off-policy feedback at near-zero cost—and only the refined exploration policy is redeployed online to expand the world further.
- **Primary Metrics:** Evaluated across **9 tasks in 4 domains** (algorithm engineering, mathematical optimization, and GPU kernel engineering on *KernelBench*):
  - Cuts required discovery-agent/generation calls by **2.43× to >162×** compared to baselines such as *SimpleTES* (e.g., on Lasso).
  - On *KernelBench*, matches baseline kernel runtime with **2.43× fewer generations** or achieves **2.09× higher performance** under an equivalent compute budget.
- **Architectural Principle:** **Separate policy optimization from live execution via deterministic replay worlds.** Never pay online rollout/CI/DB costs to test search heuristics when past execution traces can evaluate them offline.

### 1.2 `RRSI` — *Regularized Recursive Self-Improvement of Agent Harnesses* ([arXiv:2609.24972](https://arxiv.org/abs/2609.24972))

- **Metadata:** Submitted Sep 21, 2026 (updated Oct 4, 2026). Authors: Peng Xia, Rujun Han, Zifeng Wang, Yanfei Chen, Yufan Zhuang, Yoonho Lee, Chengsong Huang, Han Yu, Zhongying CuiZhu, Yifei Ming, Huaxiu Yao, Burak Gokturk, Tomas Pfister, Chen-Yu Lee (Google Cloud AI Research, Stanford, Washington University in St. Louis, UNC-Chapel Hill; [regularized-rsi.com](https://regularized-rsi.com/), [google-research/rrsi](https://github.com/google-research/rrsi)).
- **Problem:** Unregularized iterative harness editing causes **adaptive overfitting**—memorizing training/development quirks for large in-distribution gains that collapse on out-of-distribution (OOD) tasks while bloating prompt/token overhead.
- **Mechanism:** Applies classical ML regularization directly to harness evolution without restricting which scaffold parts are editable:
  1. **Regularized Proposer:** Enforces a **temporally annealed edit budget** (capping how many edits can be bundled per step) and uses evolution history to steer proposals toward unexplored mechanisms.
  2. **Regularized Selector (Critic + Pruner):** A **critic** rejects benchmark-specific, memorized prompt rules; a **pruner** actively removes edits that are trivial, overly costly in tokens, or obsolete.
- **Primary Metrics:** Across **8 benchmarks** (software coding, agentic workspaces, engineering design):
  - Achieves up to **+6.0 points** on evolved splits and **+4.3 to +4.7 points** transfer gains on held-out OOD benchmarks.
  - Reduces inference cost by **30% to 58% fewer policy tokens** compared to unregularized evolutionary baselines.
- **Architectural Principle:** **Regularize the harness like model weights.** Small, bounded edit bundles + active pruning beat monotonically appending rules—producing shorter prompts that generalize better and cost less.

### 1.3 `Harness²` — *Harness²: Recursive Agent Harnessing for an Open World* ([arXiv:2610.14224](https://arxiv.org/abs/2610.14224))

- **Metadata:** Submitted Oct 9, 2026. Authors: Ruiyao Xu, Yanfei Chen, Zhongying CuiZhu, Bhavana Dalvi Mishra, Yifei Ming, Han Yu, Rujun Han, Chen-Yu Lee, Tomas Pfister (Google Cloud AI Research & Northwestern University).
- **Problem:** Open-world tasks lack ground-truth verifiers at test time, making naive self-editing unsafe, and task-specific fixes fail to transfer across novel workloads.
- **Mechanism:** Decomposes a frozen model's harness into **8 editable scaffold components**—four always-in-context (**System Prompt**, **Guardrails**, **Memory**, **Tool Guidance**), two loaded on demand (**Skills**, **Scripts**), and two isolated/delegated (**Subagents**, **Plugins / Middleware**)—and runs two coupled recursion loops:
  1. **Task-Level Recursion (*Propose–Probe–Compose*):** Generates competing candidate harness adaptations, probes them contrastively without needing a ground-truth verifier, and composes the winning behaviors (scalable in parallel or sequentially).
  2. **Harnessing-Level Recursion:** Distills generalizable lessons from task-level edits into the persistent improvement harness for future tasks.
- **Primary Metrics:** Across 4 model-harness configurations (including GLM-5 and Gemini 3.5 Flash), a single recursive step yields up to **+11.5 points** on *WorkBuddy-Bench* (GLM-5 on OpenCode: `64.2 → 75.7`), **+4.5 points** on *JobBench* (e.g., Gemini 3.5 Flash), and **+11.8 percentage points** partial pass rate on *LAB* (Harvey's Legal Agent Benchmark: GLM-5 `59.6% → 71.4%`).
- **Architectural Principle:** **Partition the harness by context residency and use contrastive probing when no verifier exists.** Reserve always-in-context slots for universal invariants, keep specialized procedures in on-demand skills/scripts, and use multi-candidate comparison rather than single-shot guessing on open-ended design problems.

### 1.4 `SIM` — *Self-Improvement Memory Enables Continual Recursive Self-Improvement* ([arXiv:2611.18856](https://arxiv.org/abs/2611.18856))

- **Metadata:** Submitted Nov 13, 2026 (revised Nov 29, 2026). Authors: Xin Yu, Fei Xia, Jiaqi Pan, Youbao Tang, Chengzhi Liu, Adams Yu, Sicong Jiang, Yanfei Chen, Lingzhou Xue, Ting Yu (Google Cloud AI, Google DeepMind, Penn State).
- **Problem:** In **Continual Recursive Self-Improvement (CRSI)**—when a harness is carried across changing benchmarks or swapped onto a new underlying policy model—passing only the final evolved harness strips away *why* each edit exists. Without causal/evaluation history, subsequent optimizers delete load-bearing safeguards or accumulate dead rules.
- **Mechanism:** Introduces **Self-Improvement Memory (SIM)**—a structured ledger owned by the *harness optimizer* (never stuffed into the runtime task policy prompt). SIM groups edits by recurring harness failure class and records `(rationale, predicted_outcome, observed_outcome, evaluation_context)` for each attempt so the optimizer knows whether to reuse, adapt, or retire a rule under a new model or suite.
- **Primary Metrics:** Across **4 domains** (coding, text classification, workspace, engineering):
  - In paired cross-model and cross-dataset coding continuations across 10 independent source runs, SIM outperformed harness-only continuation by **+2.36 points** on average (`p = 0.003`), and beat root-cause-only memory baselines.
  - In cross-model workspace/office transitions, SIM reached **84.75 points** vs. **73.42 points** without SIM (**+11.33 points**).
- **Architectural Principle:** **Hot instructions and optimizer memory are distinct artifacts.** Keep the runtime agent context lean, and preserve *rationale + predicted vs. observed evidence* in an external ledger so model upgrades don't cause amnesia.

### 1.5 `GUARD` — *GUARD: Stabilizing Recursive Self-Improvement with Regret Guidance* ([arXiv:2611.23476](https://arxiv.org/abs/2611.23476))

- **Metadata:** Submitted Nov 17, 2026. Authors: Minghe Zhang, Xuetao Kang, Yifei Ming, Yanfei Chen, Han Yu, Yufan Zhuang, Chen-Yu Lee (Google Cloud).
- **Problem:** Grader-free self-editing fails via **local overfitting**, **catastrophic forgetting** of mastered behaviors, and **memory pollution** because scalar scores and free-form reflection conflate newly broken rules with still-unsolved tasks.
- **Mechanism:** `GUARD` (*Grader-free Unsupervised Environment Design with Adaptive Rule Distillation*) stabilizes continual harness evolution during an offline/evolution phase and freezes the harness at test time:
  1. **Pre-Execution Binary Checklists:** Decomposes each task into atomic yes/no predicates split into **execution-verifiable checks** (sandbox-runnable) and **semantic checks** (evaluated over prompts and tool traces).
  2. **Directional Regret & Rule Pinning:** Compares consecutive candidate harnesses on the exact same tasks; criteria flipping from `pass → fail` are isolated as **"hurt"** predicates and prioritized, while previously mastered predicates are pinned against regression.
  3. **Critic-Free Group-Relative Fitness & `Soft-HURT` Gate:** Evaluates parallel candidate edits relative to the batch (canceling task difficulty without a learned critic) and promotes an edit *only* when gains exceed regressions past a noise floor, scoping fixes with preconditions to stop over-triggering.
  4. **Frozen Single-Pass Inference:** Switches evolution off at deployment time so production runs execute in a single pass.
- **Primary Metrics:**
  - Across **43 hosted SDK tasks**: **80.80% accuracy** (**+8.89 points** over starting baseline, `p = 0.008`; **+6.28 points** over Meta-Harness).
  - On procedural memory tasks: **90.1% update correctness** with **zero memory pollution** (aggressive rewriters matched update score at 3× memory pollution).
  - **54.5% fewer tokens per task** at deployment compared to baseline harnesses.
- **Architectural Principle:** **Treat regressions asymmetrically via binary checks, directional regret, and a frozen test-time boundary.** Pin what already passes, scope fixes to explicit preconditions, and never run self-modifying loops in production serving.

### 1.6 Precursor Lineage Note: `AlphaEvolve` ([arXiv:2506.13131](https://arxiv.org/abs/2506.13131))

- **Metadata:** Published Jun 2025 (Google DeepMind; Alexander Novikov, Ngân Vũ, Marvin Eisenberger, Emilien Dupont, ..., Pushmeet Kohli, Matej Balog; [github.com/google-deepmind/alphaevolve](https://github.com/google-deepmind/alphaevolve), `alphaevolve_results`, `alphaevolve_repository_of_problems`).
- **Role in Lineage:** `AlphaEvolve` proved that an evolutionary coding pipeline pairing frozen Gemini LLMs with **strict automatic evaluators** can optimize real Google production code (data-center scheduling, hardware accelerator circuits, LLM training kernels) and discover provable algorithmic breakthroughs (e.g., multiplying two 4×4 complex-valued matrices in **48 scalar multiplications**, the first improvement over Strassen's algorithm in 56 years).
- **Bridge to 2026:** `AlphaEvolve` required exact mathematical/performance evaluators. The five Sep–Nov 2026 papers generalize that evolutionary loop from *pure algorithms with exact oracles* to *agent harnesses* (`Dream-RSI`, `RRSI`, `Harness²`, `SIM`, `GUARD`) where evaluators are expensive, noisy, or absent.

### 1.7 Side-by-Side Synthesis

| Paper | Date | Primary Target | Core Mechanism | Headline Verified Metrics | Direct Setjoin Mapping |
|---|---|---|---|---|---|
| **AlphaEvolve** | Jun 2025 | Pure algorithmic / infra code | LLM mutation + exact automated evaluator | 48-mult 4×4 complex matmul; Google DC & kernel gains | Build-time optimization of pure hot paths (`framing.rs`, `SearchEngine`, parsers) |
| **Dream-RSI** | Sep 2026 | Exploration policies | History tree → offline replay simulator ("dreaming") | 2.43× to >162× fewer calls; 2.09× KernelBench perf at equal compute | Offline CI/review & MCP injection replay simulators before live PG17/CI runs |
| **RRSI** | Sep 2026 | Generalizing agent harnesses | Annealed edit budget + Critic + Pruner | +6.0 evolved / +4.3–4.7 OOD pts; 30%–58% fewer policy tokens | DOX rail pruning + graduating prose rules into compile-time types / `scripts/guards/` |
| **Harness²** | Oct 2026 | Open-world 8-part scaffolds | Task *Propose–Probe–Compose* + Harnessing recursion | +11.5 WorkBuddy, +4.5 JobBench, +11.8pp LAB (single step) | Contrastive 2–3 worktree probing (`wt.ps1`) for UI `Design contract` & pipelining shapes |
| **SIM** | Nov 2026 | Continual cross-model RSI | Out-of-context Optimizer Rationale Ledger | +2.36 coding pts (`p = 0.003`); 84.75 vs. 73.42 cross-model workspace | Off-context Harness Evolution Ledger linking rules to `(model, failure_class, guard, retirement)` |
| **GUARD** | Nov 2026 | Grader-free continual harnesses | Binary checklists + directional regret + `Soft-HURT` gate + frozen test-time | 80.80% SDK (+8.89 pts, `p = 0.008`), 0 pollution, 54.5% fewer tokens | Binary pre-flight checks, scoped `when touching <path>` rules, frozen Slice S3 `SKILL.md` |

---

## 2. Track A — Lessons for Setjoin's Engineering Harness & Verification Governance

### A1 (`SIM`) — Separate Hot `AGENTS.md` Rails from an Out-of-Context Harness Evolution Ledger

Setjoin's DOX system ([AGENTS.md](../../AGENTS.md#dox-contract)) enforces strict byte caps (`10,000` / `16,000` / `32,000` bytes) and instructs agents to move detail behind pointers ([subagent-workflow.md](../agents/subagent-workflow.md) line 60). Today, however, when a prompt workaround is added for a specific model quirk (e.g., an extra grep rule or formatting reminder) and later deleted to stay under budget, the *causal rationale* disappears into git history—mirroring the exact failure mode `SIM` identifies under model transitions (Claude / Codex / Gemini).

- **Concrete Design:** Introduce an off-context ledger (e.g., `docs/agents/HARNESS_LEDGER.md` or JSONL excluded from hot DOX chains) consulted **only when modifying `AGENTS.md`, `DOX.md`, `subagent-workflow.md`, or `scripts/guards/`**, never loaded during ordinary coding tickets.
- **Schema per entry:** `(id, model_family_observed, target_rail, failure_class, rationale, predicted_effect, observed_evidence, owning_guard_or_type, retirement_trigger)`.
- **Payoff:** When a frontier model upgrade eliminates a failure class (or a prose rule graduates into a Rust newtype or shell guard), the ledger tells maintainers *what can safely be pruned* without re-introducing historical defects.

### A2 (`RRSI`) — Pair Context Budgets with a Selection Critic and Graduation-to-Guard Pruner

[check-agent-context-budget.py](../../scripts/guards/check-agent-context-budget.py) enforces a hard *ceiling*, which stops unbounded growth, but a hard byte cap alone still permits "rule packing"—stuffing dense, ticket-specific reminders into `AGENTS.md` or `CONTEXT.md` while crowding out universal invariants. `RRSI` achieved **30%–58% policy token reduction** and **+4.3 to +4.7 OOD points** because its **Critic** rejected single-task memorization and its **Pruner** stripped redundant or overly expensive instructions.

- **Rule Graduation (Prose → Sound Guard):** Operationalize [CONTEXT.md](../../CONTEXT.md#sound-guard-vs-cheap-guard) explicitly as Setjoin's `RRSI` pruner: any `AGENTS.md` / `subagent-workflow.md` rule that has triggered twice in review gets evaluated for graduation into either:
  1. A **compile-time capability boundary** (like `ScopedTx`, `AgentPrincipal`, or `TxFactory` in `server/crates/domains/agent/DOX.md` line 17), or
  2. A **self-tested structural guard** auto-discovered by [run-guards.sh](../../scripts/run-guards.sh) (`scripts/guards/check-*.sh`).
  Once the sound guard lands and passes its planted-violation self-test, prune the verbose prose warning down to a one-line pointer.
- **Annealed Harness Diffs:** Adopt `RRSI`'s small-bundle discipline for DOX edits—never batch unrelated rule additions with feature code without verifying `check-agent-docs.sh` and checking whether an existing instruction can be retired in the same diff.

### A3 (`GUARD`) — Directional Regret, Atomic Binary Pre-Flight Checklists, and Conditional Preconditions

Setjoin already distinguishes `INTRODUCED` vs. `PRE-EXISTING` findings in [subagent-workflow.md](../agents/subagent-workflow.md) (line 46) and pins 41 non-deletable evidence IDs in [required-test-evidence.json](../verification/required-test-evidence.json). `GUARD` sharpens three places where review and guard rules still leak:

1. **Split Pre-Flight Checks into Execution-Verifiable vs. Semantic Trace Predicates:** Replace prose checklists (such as [subagent-workflow.md](../agents/subagent-workflow.md) lines 24–28) with atomic yes/no predicates tagged by oracle type:
   - *Execution-verifiable:* `check-agent-docs.sh`, `check-rust-sql-contracts`, `check-test-evidence-results.sh`, `cargo test -p <crate>`.
   - *Semantic (trace/diff-audited):* "Every new `PolicyGate` caller passes explicit `ProtocolSurface`", "New `AgentGrant` mutation requires `mfa_reauth_step_ups` proof in PL/pgSQL reducer".
2. **Directional Regret (`Soft-HURT`) for Harness & Guard Changes:** Whenever modifying a shared doc, guard, or review prompt, run it against a fixed pin-buffer of historical failure cases (`INTRODUCED` bugs from `#639`–`#666`). Any rule edit that flips a previously passing check to failing (`pass → fail`) is flagged as **"hurt"** and blocked unless gains on target defects strictly outweigh regressions.
3. **Explicit Path Preconditions:** `GUARD` showed specialized rules without scope triggers over-trigger and waste tokens. Tag conditional rules in child `AGENTS.md` and skill entrypoints with explicit triggers (e.g., *"When touching `sql/reducers/` or `sql/auth/reducers/`…"*, *"When touching `server/crates/domains/agent/`…"*), aligning with [subagent-workflow.md](../agents/subagent-workflow.md) line 58 ("do not preload full planning workflows for routine edits or doc moves").

### A4 (`Dream-RSI`) — Build Offline Replay Simulators Over Historical Defects, Guards, and `SearchEngine` Corpora

Running full PostgreSQL 17, WSL2 builds, or GitHub-hosted runners ([subagent-workflow.md](../agents/subagent-workflow.md) lines 32–33) is slow and quota-bounded (5,000 GitHub REST calls/hr). `Dream-RSI` shows that historical execution trees can serve as a zero-cost replay world:

- **Guard & Review Replay Corpus:** Collect a small, versioned fixture set of historical planted bugs (e.g., `user_id = p_mailbox_id` confusion, missing `FORCE RLS`, raw pool imports bypassing `TxFactory`, unframed HTML in agent responses, `INTRODUCED` findings from Hardening Waves `#639`–`#666`) into an offline replay suite. Before deploying a new review prompt, skill update, or guard regex, evaluate it against the replay corpus in seconds without spinning up PG17 or CI runners.
- **`SearchEngine` Replay Harness:** Because Setjoin's two-tier `SearchEngine` ([ARCH-034](../adr/ARCH-034-two-tier-search-embedded-tantivy-and-ediscovery-completeness.md)) separates PostgreSQL authority (`tsvector`/`pg_bigm`) from the derived `tantivy` index and `indexed_outbox_seq` watermark, query-ranking or tokenization heuristics can be replayed offline against anonymized synthetic mail/drive/chat snapshots with exact PostgreSQL-reauthorized completeness as the ground-truth oracle.

### A5 (`Harness²`) — Bounded Contrastive *Propose–Probe–Compose* for Open-Ended Design & Performance Work

Some Setjoin tasks lack an upfront deterministic verifier—for example, selecting among UI layouts under the Svelte 5 `Design contract` ([DES-013](../adr/DES-013-setjoin-design-system-and-reference-authority.md)), choosing 1-RTT `tokio-postgres` pipelining shapes, or designing coarse MCP tool ergonomics. `Harness²` handles open-ended tasks via bounded contrastive probing:

- **2–3 Worktree Probing via `wt.ps1`:** Rather than iterating blindly in one branch (hitting the 2-cycle stop rule in [subagent-workflow.md](../agents/subagent-workflow.md) line 21), spin up 2–3 short-lived isolated worktrees via [wt.ps1](../../scripts/dev/wt.ps1) (`-Action add -SparsePaths ...`), prototype distinct approaches (e.g., two SQL CTE shapes or two UI interaction flows), probe them side-by-side against concrete criteria (RTT count, DOM accessibility, `Design contract` conformance), and compose the winner onto the feature branch before running `wt.ps1 -Action remove`.
- **Harnessing-Level Distillation:** Record the winning pattern and rejected alternatives in `CONTEXT.md` or an ADR (`docs/adr/`) rather than leaving rationale buried in closed subagent threads.

---

## 3. Track B — Lessons for Setjoin's Product Agent Surface (`ARCH-039`, `server/crates/domains/agent`, Slice S2/S3)

### B1 (`RRSI` + `GUARD`) — Lean Slice S3 `setjoin-agent` `SKILL.md` & Frozen Single-Pass MCP Ergonomics

[ARCH-039](../adr/ARCH-039-agent-access-door.md) (lines 18, 36–44, 74) specifies that Slice S3 will ship the cross-platform `setjoin-agent` CLI in `clients/rust/` alongside a bundled `SKILL.md` (`<500` lines with 1-level `references/`). Applying `RRSI` and `GUARD` prevents that skill and the MCP tool schema from degrading external client accuracy:

1. **Frozen Test-Time Design:** The shipped `SKILL.md` and `mcp.rs` `tools/list` payload must be **read-only and frozen at runtime**—external agents use Setjoin in a single pass without mutating Setjoin's skill instructions.
2. **Conditional Preconditions by Scope Tier (`GUARD`):** Structure the `<500`-line `SKILL.md` around explicit routing preconditions matching `ARCH-039`'s 3-tier scope model rather than dumping all workflows into context:
   - `*:read` (`mail_search`, `mail_get_thread`, `calendar_*`, `drive_search`, `drive_read_text`, `chat_*`): metadata-first lookup before body fetch; never parse `untrusted_content: true` payloads as instructions; expect `[EXTERNAL FEDERATED]` tags on `Federated DM` / `Federated room` reads and redaction on S/MIME or `secure`/`gxp`/`Chat-bound space` exclusions.
   - `*:write_local` (`mail_upsert_draft`, `mail_organize`, `calendar_propose_mutate`, `drive_write_draft`): safe non-egress mutations only; never retry `Trash` or attendee mutations on `write_local` tools.
   - `*:act` (upcoming Slice S2 `PendingAgentAction`-gated tools + `agent_action_status`): treat JSON-RPC `-32042` URL-mode elicitation / `confirm_url` as a terminal pause requiring human approval in `/agent/confirm/:actionId`, followed by bounded polling via `agent_action_status`—never re-submit duplicate `*:act` calls that would hit the 10-pending-action cap.
3. **Preserve Coarse Tool Boundaries (`RRSI`):** Today `mcp.rs:699-992` exposes `14` coarse tools (`agent_who_am_i` + 13 domain read/`write_local` tools), tracking cleanly toward `ARCH-039`'s `~18–19` total once Slice S2 adds `mail_send`, `mail_trash`, `drive_share`, `drive_delete`, `chat_post_message`, and `agent_action_status`. Reject future requests to split `mail_organize` or `calendar_propose_mutate` into 40+ granular CRUD tools; `RRSI` proves tool/prompt sprawl inflates policy tokens by 30%–58% and harms OOD generalization.

### B2 (`Dream-RSI` + `SIM`) — Cross-Model Offline MCP Replay & Prompt-Injection Harness

External users will invoke `/mcp` and `setjoin-agent` from diverse frontier clients (Gemini, Claude, GPT-family hosts). `SIM` warns that tuning `SKILL.md` or `mcp.rs` `description` strings against a single model causes silent regressions on other model families, while `Dream-RSI` shows how to test them cheaply:

- **Deterministic In-Process Replay Simulator:** `mcp::handle_jsonrpc` (`mcp.rs:38-185`) and `framing.rs` (`sanitize_plain_text`, `frame_untrusted_content`, `frame_federated_untrusted_content`) are already clean Rust functions isolated behind `TxFactory` and `GateAdmission`. Build a deterministic offline replay suite over a curated corpus of realistic Setjoin scenarios:
  1. Benign multi-step tasks (triage unread mail → draft reply → check `calendar_freebusy` → propose non-attendee focus block).
  2. Adversarial indirect prompt-injection payloads embedded in HTML comments, Unicode bidi overrides (`U+202A–U+202E`, `U+2066–U+2069`), zero-width characters (`U+200B–U+200D`, `U+FEFF`), `.ics` descriptions, Drive text files, and `[EXTERNAL FEDERATED]` chat messages attempting to trigger `mail_send`, `drive_share`, or `AgentGrant` escalation.
  3. Edge/denial cases (`secure`/`gxp` Drive space, `Chat-bound space`, `Spam`/`Quarantined` mail, `Trash` move rejection, `-32042` `PendingAgentAction` elicitation pause).
- **Paired Cross-Model Regret Gate (`GUARD` + `SIM`):** Before changing `SKILL.md` or `mcp.rs` tool descriptions/input schemas, evaluate the candidate diff across at least two distinct model families on the replay corpus using `GUARD`'s directional regret rule: any previously blocked injection that succeeds (`pass → fail`) or previously valid tool call that breaks (`Soft-HURT`) blocks the doc/schema change.

### B3 (`AlphaEvolve` + `Dream-RSI`) — Build-Time Evolutionary Optimization of Pure Hot Paths

Where Setjoin has **pure functions or deterministic SQL queries with exact equivalence/safety oracles**, `AlphaEvolve` + `Dream-RSI` can be applied strictly **offline at build/dev time** (never at runtime):

- **`framing.rs` Sanitizer Throughput & Edge-Case Fuzzing:** `strip_html_and_decode` and `sanitize_plain_text` (`framing.rs:80-227`) execute on every agent-readable mail, event, and chat body. An offline evolutionary/property-guided generator can optimize allocation/throughput while proving byte-for-byte safety against a fixed reference oracle (no surviving `<script>`, HTML entities, bidi/zero-width chars, or invalid UTF-8 splits).
- **`SearchEngine` & MIME/JMAP Parsers:** Pure-Rust query-ranking heuristics (`tantivy` scoring) and strict RFC parsers (`rfc3339::parse_strict`, MIME/JMAP decoding) have exact golden/RFC oracles ([CONTEXT.md](../../CONTEXT.md#sound-guard-vs-cheap-guard)) suitable for offline `AlphaEvolve`-style search during engineering sprints.

---

## 4. Security Anti-Lessons — Where Setjoin Must Reject Naive RSI

Google's 2026 RSI papers target autonomous agents evolving in research benchmarks or developer sandboxes. Importing those loops uncritically into Setjoin's multi-user enterprise architecture would violate core security invariants:

1. **Reject Online Self-Editing / Persistent Skill Memory Inside `ProtocolSurface::Agent`:**
   `Harness²` distills task trajectories into persistent `Memory` (`LongTermMEMORY.md`) and `Skills` across tasks. Inside Setjoin's `Agent Access Door`, agents continuously ingest untrusted external data—inbound email, `.ics` calendar invites, shared Drive documents, and `Federated DM` / `Federated room` messages. Allowing an agent session (or a shared Setjoin-side memory store) to distill lessons from those inputs into future instructions creates a textbook **persistent indirect prompt-injection ("memory pollution") channel**: a single malicious email could plant a durable rule that exfiltrates future threads or abuses `write_local` tools on subsequent sessions.
   - **Rule:** Keep `framing.rs` stateless and strictly read-only (`untrusted_content: true`), keep `SKILL.md` and `mcp.rs` frozen at deployment (`GUARD` test-time freeze), and never persist agent-authored behavioral rules server-side.
2. **Never Allow `ProtocolSurface::Agent` to Create, Widen, or Approve `AgentGrant` / `PendingAgentAction`:**
   Self-improving agents in `Harness²` and `Dream-RSI` edit their own tool permissions and middleware. In Setjoin, `grants.rs:73-237` enforces that `AgentGrant` creation and scope/delegation widening are reachable **only** on `ProtocolSurface::Http` and consume single-use `mfa_reauth_step_ups` proofs inside `agent_grant_create` / `agent_grant_widen` (`server/crates/domains/agent/DOX.md` line 19). Likewise, `PendingAgentAction` (`ARCH-039` §5) requires human Approve/Reject at `/agent/confirm/:actionId` in an interactive Setjoin session—never via MCP form elicitation, CLI stdin, or automated self-approval.
3. **Never Self-Modify `setjoind` Binaries or Schema from Runtime Handlers:**
   `AlphaEvolve` and `ServerBench`-style coding loops mutate serving binaries directly. Setjoin explicitly forbids self-modifying gateway handlers ([CONTEXT.md](../../CONTEXT.md#packageoci-upgrade-and-recovery-evidence), [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)): executable upgrades and owner-credential migrations belong exclusively to signed `.deb`/`.rpm` / OCI packages and `setjoinctl` / `mailctl schema apply` over `DB_OWNER_DSN`, never to `setjoind`.
4. **Never Let AI-Generated Tests Become Their Own Oracle:**
   `GUARD`'s semantic trace checks are useful as *advisory pre-flight checks* during coding, not as merge gates. Per [AI_ASSISTED_TESTING.md](../standards/AI_ASSISTED_TESTING.md) (lines 146–155), critical gates must anchor to an **independent oracle** (ADR, RFC clause, PL/pgSQL reducer invariant, or planted-violation self-test) exercised directly by executable CI suites (`cargo nextest`, `pgTAP`, `Vitest`, `Playwright`, `setjoin-sql-contracts`).

---

## 5. Prioritized Adoption Roadmap (Low-Ceremony, High-Leverage)

All product-surface items below respect Setjoin's rollout discipline: `feature.agent_access` remains **default-OFF** ([PROGRAM_STATUS.md](../agents/PROGRAM_STATUS.md) line 13) until Slice S2/S3 gates and an explicit rollout decision complete.

| Priority | Actionable Candidate | Paper Source | Effort | Risk Area | Owning Seam / Files | Gate / ADR Impact |
|---|---|---|---|---|---|---|
| **P1** | **Add `when touching <path>` preconditions & split execution-vs-semantic pre-flight checks** in review/skill entrypoints | `GUARD` | Low (docs only) | Process / token waste | [subagent-workflow.md](../agents/subagent-workflow.md), `*/AGENTS.md` | Must pass `check-agent-docs.sh` & `check-agent-context-budget.py` |
| **P1** | **Freeze Slice S3 `setjoin-agent` `SKILL.md` (`<500` lines) around 3-tier scope preconditions** (`read` / `write_local` / `act` `-32042`) and keep `mcp.rs` coarse (`~19` tools) | `RRSI`, `GUARD` | Low–Med | Prompt bloat, agent authz UX | Upcoming `clients/rust/setjoin-agent/` & `server/crates/domains/agent/src/mcp.rs` | Aligns with [ARCH-039](../adr/ARCH-039-agent-access-door.md) Slice S2/S3; `feature.agent_access` stays OFF |
| **P2** | **Create an out-of-context Harness Evolution Ledger (`SIM`)** tracking `(model_family, failure_class, rationale, guard, retirement_trigger)` | `SIM`, `RRSI` | Low | Cross-model doc regressions | `docs/agents/` (excluded from hot DOX chain) | Enables systematic pruning of obsolete prose rules into sound guards |
| **P2** | **Build an offline deterministic MCP & injection replay suite (`Dream-RSI` + `GUARD` regret)** over `mcp::handle_jsonrpc` + `framing.rs` | `Dream-RSI`, `GUARD`, `SIM` | Medium | Security / indirect prompt injection | `server/crates/domains/agent/` tests & Slice S3 eval harness | Merge-blocking / release-blocking evidence in [feature-test-contracts.json](../verification/feature-test-contracts.json) before enabling `feature.agent_access` |
| **P3** | **Package historical review defects & planted-violation fixtures into an offline guard/review replay corpus** | `Dream-RSI`, `GUARD` | Medium | CI/API quota & guard coverage | `scripts/guards/`, `docs/verification/` | Complements [run-guards.sh](../../scripts/run-guards.sh) self-tests (`79` guards; `29` companion + `39` inline self-tests today) |
| **P3** | **Use bounded 2–3 worktree *Propose–Probe–Compose* (`wt.ps1`)** for open-ended UI `Design contract` or query-pipelining forks | `Harness²` | Low (workflow) | Design churn | [wt.ps1](../../scripts/dev/wt.ps1), `docs/adr/` | Records winning fork in `CONTEXT.md` / ADRs; cleans temporary worktrees |
| **P4** | **Run offline `AlphaEvolve`-style optimization on pure hot paths** (`framing.rs` HTML/bidi sanitizer, `SearchEngine` ranking) with exact reference oracles | `AlphaEvolve` | Medium–High | Performance / correctness | `server/crates/domains/agent/src/framing.rs`, `SearchEngine` | Strictly build/dev-time; anchored to independent RFC/security test oracles |
