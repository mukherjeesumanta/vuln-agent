# vuln-agent — Codebase Overview

> **Audience:** Frontend web developers who want to understand what this application does,
> how it is structured, and which part of the code is responsible for each step.
> No prior knowledge of AI agents or Python agentic frameworks is required.

---

## Table of Contents

1. [What Is This Application?](#1-what-is-this-application)
2. [The Big Picture — How It Works End-to-End](#2-the-big-picture--how-it-works-end-to-end)
3. [Project Structure](#3-project-structure)
4. [Module-by-Module Breakdown](#4-module-by-module-breakdown)
   - [CLI Entry Point](#41-clipy--the-entry-point)
   - [Workflow / Agent Graph](#42-agentsworkflowpy--the-brain)
   - [Config / Settings](#43-configsettingspy--configuration-loader)
   - [Models — Data Shapes](#44-models--data-shapes)
   - [Tools — The Workers](#45-tools--the-workers)
5. [The End-to-End Workflow (Step by Step)](#5-the-end-to-end-workflow-step-by-step)
6. [LLM vs. Deterministic — What Uses AI?](#6-llm-vs-deterministic--what-uses-ai)
7. [Human Approval Gate](#7-human-approval-gate)
8. [Safety Guardrails](#8-safety-guardrails)
9. [Technologies, Languages & Frameworks Used](#9-technologies-languages--frameworks-used)
10. [Environment Variables Reference](#10-environment-variables-reference)

---

## 1. What Is This Application?

**vuln-agent** is a command-line AI agent that:

1. Reads a vulnerability report from **Snyk** (or `npm audit`) for an npm/Node.js project.
2. Uses an **LLM (Large Language Model)** to analyze each vulnerability and decide the safest fix.
3. Presents a proposed **remediation plan** to the developer for approval.
4. Automatically edits `package.json`, runs `npm install`, and validates the result.
5. **Commits** the changes to a new Git branch, **pushes** it, and **opens a GitHub Pull Request**.

Think of it as a smart, automated developer that scans for security issues, figures out how to fix them, shows you the plan, waits for your approval, makes the fixes, and raises a PR — all in one command.

---

## 2. The Big Picture — How It Works End-to-End

```
Developer runs: vuln-agent run --repo-path ... --vuln-file ...
                          │
           ┌──────────────▼──────────────┐
           │         cli.py              │  ← parses CLI args, builds initial state,
           │    (typer CLI entry point)  │    streams events from the graph
           └──────────────┬──────────────┘
                          │
           ┌──────────────▼──────────────────────────────────────────┐
           │           agents/workflow.py  (LangGraph StateGraph)    │
           │                                                         │
           │  validate_inputs → inspect_repository                   │
           │       → parse_vulnerabilities → analyze_vulnerabilities  │
           │       → plan_remediation                                 │
           │       → [⏸ HUMAN APPROVAL GATE]                         │
           │       → setup_git_branch → apply_fixes                  │
           │       → validate_fixes → (second_pass_overrides)?       │
           │       → commit_changes → final_snyk_check               │
           │       → push_and_create_pr → final_report               │
           └──────────────────────────────────────────────────────────┘
                          │
              Uses these tool modules:
              parser.py · repo_inspector.py · analyzer.py
              planner.py · executor.py · validator.py
              git_manager.py · pr_manager.py
```

---

## 3. Project Structure

```
vuln_agent/
├── cli.py                    ← Command-line interface (entry point)
├── agents/
│   └── workflow.py           ← The AI agent graph (all phases, all routing)
├── config/
│   └── settings.py           ← Reads .env / environment variables
├── models/
│   ├── vulnerability.py      ← Core data shapes (Pydantic models)
│   └── state.py              ← Shared agent state passed between all phases
├── prompts/
│   └── templates.py          ← All LLM prompt strings
└── tools/
    ├── parser.py             ← Parses Snyk JSON / CSV / npm audit JSON
    ├── repo_inspector.py     ← Checks if the repo is a valid npm Git project
    ├── analyzer.py           ← LLM-assisted: decides HOW to fix each vuln
    ├── planner.py            ← Builds the remediation plan (LLM + deterministic)
    ├── executor.py           ← Actually edits package.json and runs npm install
    ├── validator.py          ← Runs tests, build, lint, Snyk rescan, npm audit
    ├── git_manager.py        ← All Git operations (branch, commit, push, rollback)
    └── pr_manager.py         ← Creates the GitHub Pull Request via API

tests/
├── fixtures/
│   ├── vulnerabilities.json  ← Sample Snyk JSON for testing
│   └── vulnerabilities.csv   ← Sample Snyk CSV for testing
├── test_parser.py
├── test_repo_inspector.py
├── test_git_manager.py
└── test_executor.py
```

---

## 4. Module-by-Module Breakdown

### 4.1 `cli.py` — The Entry Point

**What it does:**  
This is where the program starts. It defines three CLI sub-commands using the **Typer** library:

| Command | Purpose |
|---|---|
| `vuln-agent run` | Full pipeline: analyze → plan → approve → fix → commit → PR |
| `vuln-agent parse` | Parse a Snyk file and display the vulnerabilities (no changes made) |
| `vuln-agent inspect` | Inspect a repository and show its structure (no changes made) |

**Key responsibilities of `run`:**
- Validates environment config (e.g. the LLM API key).
- Builds the initial `AgentState` (the shared object passed between all phases).
- Calls `build_graph()` to get the LangGraph workflow.
- **Streams graph events** — runs phases 1–3 (parse, analyze, plan), then pauses for human approval.
- Displays the remediation plan as a **Rich table** in the terminal for the developer to review.
- If the developer approves (`y`), marks the plan as approved and **resumes the graph** to execute the fixes.
- Prints the final result: PR URL, commit SHA, or error.

> **Frontend analogy:** `cli.py` is like the `index.js` of a React app — it's the entry point that wires everything together.

---

### 4.2 `agents/workflow.py` — The Brain

**What it does:**  
This is the heart of the application. It defines a **LangGraph `StateGraph`** — a directed graph where each node is a function (called a "phase"), and edges define what runs next (sometimes conditionally, e.g. "go to rollback if validation fails").

Every node:
- Receives the shared `AgentState` object.
- Returns a `dict` of state updates (LangGraph merges these in).
- Appends an entry to `state.audit_log` for traceability.
- Sets `state.error` to stop the graph on fatal failures.

**The nodes (phases) defined here:**

| Node function | Phase | What it does |
|---|---|---|
| `node_validate_inputs` | Pre-flight | Checks repo path, vuln file, branch name exist |
| `node_inspect_repository` | Phase 1 | Calls `repo_inspector` to learn about the repo |
| `node_parse_vulnerabilities` | Phase 1 | Calls `parser` to read the Snyk file |
| `node_analyze_vulnerabilities` | Phase 2 | Calls `analyzer` (LLM) to decide fix per vuln |
| `node_plan_remediation` | Phase 3 | Calls `planner` (LLM + deterministic) to build the plan |
| `node_human_approval` | Gate | Pauses for human review; no-op in `auto_approve` mode |
| `node_setup_git_branch` | Phase 4 | Creates a new fix branch via `git_manager` |
| `node_apply_fixes` | Phase 5 | Calls `executor` to edit package.json + run `npm install` |
| `node_validate_fixes` | Phase 6 | Calls `validator` to run tests/build/lint/audit |
| `node_second_pass_overrides` | Phase 6b | If high/critical vulns remain, tries npm overrides as a second attempt |
| `node_rollback` | Fallback | If validation fails, reverts the branch via `git_manager` |
| `node_commit_changes` | Phase 7 | LLM writes commit message; `git_manager` commits |
| `node_final_snyk_check` | Phase 7b | Runs `snyk test` one final time for the PR report |
| `node_push_and_create_pr` | Phase 8 | Pushes branch; LLM writes PR description; `pr_manager` creates the PR |
| `node_final_report` | Phase 9 | Prints a full audit log to the console |

**Routing functions** (conditional edges):
Each `route_after_*` function reads the current state and returns the name of the next node to run. For example, `route_after_validate` returns `"commit_changes"` if validation passed, `"second_pass_overrides"` if high/critical vulns remain and the second pass hasn't been tried yet, or `"rollback"` otherwise.

**Graph compilation:**
`build_graph()` assembles all nodes and edges into a compiled `CompiledStateGraph`. A `MemorySaver` checkpointer enables the graph to **pause and resume** — this is how the human approval gate works.

> **Frontend analogy:** `workflow.py` is like a Redux store + reducer combo where each "action" (node) transforms a global state object, and the routing functions are like `switch` cases that decide what happens next.

---

### 4.3 `config/settings.py` — Configuration Loader

**What it does:**  
Reads all configuration from environment variables (or a `.env` file). Exposes a singleton `AgentConfig` dataclass.

Key settings:

| Setting | What it controls |
|---|---|
| `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL` | Connects to the IBM Consulting Advantage LLM gateway |
| `GITHUB_TOKEN`, `GITHUB_REPO` | GitHub API access for creating PRs |
| `AUTO_APPROVE` | Skips the human approval prompt (for CI pipelines) |
| `CREATE_DRAFT_PR` | Whether the created PR is a draft (safer; default: `true`) |
| `RUN_TESTS`, `RUN_BUILD`, `RUN_LINT` | Toggle which validation steps to run |
| `RUN_SNYK_RESCAN`, `RUN_NPM_AUDIT` | Toggle security rescans after fixes |
| `ALLOW_DIRTY_TREE` | Whether the agent can proceed if the repo has uncommitted changes |

The `get_llm()` method instantiates a `ChatOpenAI` client pointed at the IBM Consulting Advantage (ICA) gateway — an OpenAI-compatible endpoint.

---

### 4.4 Models — Data Shapes

#### `models/vulnerability.py` — Core Data Models

Defines the **Pydantic data classes** that represent what the agent knows about each vulnerability and the proposed fix.

| Class | Purpose |
|---|---|
| `Severity` | Enum: `critical`, `high`, `medium`, `low`, `unknown` |
| `DependencyType` | Enum: `direct`, `transitive`, `unknown` |
| `RemediationAction` | Enum: the action to take (e.g. `upgrade_direct`, `npm_override`, `manual_review`) |
| `ConfidenceLevel` | Enum: how confident the LLM is about the fix (`high`, `medium`, `low`, `none`) |
| `Vulnerability` | A single vulnerability record (package, version, severity, fix target, etc.) |
| `RemediationPlanItem` | One line in the final plan: package + action + versions + risk flag |
| `RemediationPlan` | The complete plan: list of items, totals, approval flag |

> **Frontend analogy:** These are like TypeScript interfaces / Zod schemas — they define the shape of the data flowing through the app.

#### `models/state.py` — Shared Agent State

`AgentState` is the **single source of truth** threaded through every node in the graph. Think of it as the Redux store. Every node reads from it and returns partial updates that LangGraph merges in.

Key fields (grouped by phase):

| Phase | State fields |
|---|---|
| Inputs | `repo_path`, `vuln_file_path`, `base_branch`, `github_repo`, `auto_approve` |
| Phase 1 — Repo inspect | `repo_valid`, `package_json_path`, `has_test_script`, `has_build_script` |
| Phase 1 — Parse | `vulnerabilities`, `snyk_safe_versions`, `parse_errors` |
| Phase 2 — Analyze | `analyzed_vulnerabilities` |
| Phase 3 — Plan | `remediation_plan` |
| Phase 4 — Git | `fix_branch`, `stashed_changes` |
| Phase 5 — Fixes | `changed_files`, `applied_fixes` |
| Phase 6 — Validate | `validation`, `validation_passed`, `rollback_performed` |
| Phase 7 — Commit | `commit_sha`, `commit_message` |
| Phase 8 — PR | `pr_url`, `pr_number` |
| Cross-cutting | `error`, `warnings`, `audit_log` |

`AuditEntry` is appended to `audit_log` by every node — this provides a full tamper-evident trail of everything the agent did.

`ValidationResult` stores the results of the post-fix validation: whether `npm install`, tests, build, lint, Snyk rescan, and `npm audit` all passed.

---

### 4.5 Tools — The Workers

Each tool in `vuln_agent/tools/` does one focused job. Most are **fully deterministic** (no AI); only `analyzer.py` and `planner.py` call the LLM.

---

#### `tools/parser.py` — Vulnerability File Parser

**What it does:** Reads the Snyk/npm audit file and converts it into a list of `Vulnerability` objects.

**Supported formats:**
- Snyk JSON (`snyk test --json > file.json`) — handles multiple Snyk schema versions
- Snyk CSV (exported from Snyk web UI)
- npm audit JSON (`npm audit --json > file.json`)

**Key functions:**
- `parse_vulnerabilities(path)` — auto-detects format, returns `(vulns, errors, safe_versions)`
- `deduplicate_vulnerabilities(vulns)` — removes duplicates (same package + version + severity)
- `_extract_snyk_safe_versions(data)` — extracts Snyk's recommended upgrade target for each package from the `remediation.upgrade` block (this is the "one version that fixes all vulns for this package")

---

#### `tools/repo_inspector.py` — Repository Inspector

**What it does:** Inspects the target npm repository and collects everything the agent needs to know before touching anything.

**Key function:** `inspect_repository(repo_path)` → returns a `RepoInfo` dataclass.

**What it checks:**
- Is this a Git repository?
- Is there a `package.json`? A lockfile?
- Is it a monorepo (npm workspaces, Lerna, Nx, Turborepo)?
- What are the direct and dev dependencies?
- Is there a `test`, `build`, or `lint` npm script?
- Is the working tree clean?
- What is the current branch?

> This is entirely deterministic — no LLM, no network calls.

---

#### `tools/analyzer.py` — LLM Vulnerability Analyzer

**What it does:** For each vulnerability, calls the LLM to decide:
- What action to take (direct upgrade, npm override, manual review, etc.)
- What exact version to upgrade to
- Whether there is a breaking-change risk
- Whether human approval is required

**Architecture (hybrid):**
1. **Deterministic pre-screening** — marks "already fixed" or "no fix available" without LLM.
2. **LLM call** — sends a structured prompt with the vuln details and the repo's dependency map; receives structured JSON back.
3. **Deterministic post-processing (safety rules)** — validates the LLM's version string with `packaging.Version`, overrides hallucinated versions, flags major version bumps, enforces that `replace_package` always requires human approval.

**Key safety guarantee:** The LLM only *describes* what to do (JSON). It never directly modifies files or runs commands.

**Retry logic:** Up to 3 attempts with exponential backoff on network/API errors. Falls back to `MANUAL_REVIEW` on failure.

---

#### `tools/planner.py` — Remediation Planner

**What it does:** Takes the list of analyzed vulnerabilities and builds a `RemediationPlan`.

**Steps:**
1. Groups vulnerabilities that affect the same package into a single plan item (upgrading once fixes all).
2. Picks the **highest** target version across all vuln records for each package (to avoid under-upgrading).
3. Builds `RemediationPlanItem` objects deterministically.
4. Optionally calls the LLM to check for conflicts or dependencies between fixes (the LLM can only add notes; it cannot change versions).
5. Counts auto-fixable vs. manual-review items.
6. Sorts by severity (critical first).

---

#### `tools/executor.py` — Fix Executor

**What it does:** Applies the approved remediation plan to the repository. **Fully deterministic — no LLM.**

**Fix strategies:**

| Action | What the executor actually does |
|---|---|
| `upgrade_direct` | Edits the version range in `package.json`, runs `npm install` |
| `npm_override` | Adds/updates the `overrides` block in `package.json`, runs `npm install` |
| `upgrade_transitive` | Treated as `npm_override` (safest mechanism) |
| `replace_package` | Always skipped — requires human action |
| `manual_review` / `no_fix_available` | Skipped and logged |

**Auto-fallback:** If a `upgrade_direct` fails because the package isn't in `package.json` (it's a transitive dep), the executor automatically retries with `npm_override`.

**Rollback on failure:** If `npm install` fails after a `package.json` edit, the executor restores the original `package.json` before reporting failure (deep copy is taken before any mutation).

**Second-pass overrides** (`apply_npm_overrides_for_packages`): bulk-applies npm overrides for any high/critical packages that remain after the first validation. Writes all overrides in one `package.json` edit, runs `npm install` once.

---

#### `tools/validator.py` — Fix Validator

**What it does:** After the fixes are applied, runs a series of checks to verify nothing broke and the vulnerabilities are actually resolved.

**Validation steps (all optional, controlled by config):**

| Step | What it runs |
|---|---|
| `install` | `npm install` — ensures dependencies resolve correctly |
| `tests` | `npm test` — runs the project's test suite |
| `build` | `npm run build` — ensures the project still compiles |
| `lint` | `npm run lint` — ensures code style is unchanged |
| `snyk_rescan` | `snyk test --json` — re-scans with Snyk to count remaining vulns |
| `audit` | `npm audit` — counts remaining vulnerabilities via npm |

**`run_final_snyk_check`:** Runs one authoritative `snyk test` after the commit is made. Produces a `FinalSnykCheckResult` with:
- Count of remaining critical/high/medium/low vulns
- `ManualInterventionItem` list for anything that couldn't be auto-fixed
- A formatted human-readable "manual intervention report" that goes into the PR description

---

#### `tools/git_manager.py` — Git Operations

**What it does:** All Git operations. **Fully deterministic — no LLM.**

**Key operations:**

| Function | What it does |
|---|---|
| `verify_repo` | Confirms the repo and base branch exist |
| `generate_branch_name` | Creates `fix/vulnerability-fixes-DD-MM-YYYY` (adds `-2`, `-3` if taken) |
| `fetch_remote` | `git fetch origin` |
| `update_base_branch` | Fast-forward-only merge from remote |
| `create_fix_branch` | `git checkout -b fix/...` from base branch |
| `stash_changes` | `git stash push --include-untracked` if tree is dirty |
| `stage_files` | `git add -- [explicit list]` (never `git add .`) |
| `create_commit` | `git commit -m <message>` — returns the SHA |
| `push_branch` | `git push origin branch:branch` (never force-push) |
| `rollback_to_branch` | Checks out base branch, deletes the fix branch, pops stash |

**Protected branches:** The agent will never push to `main`, `master`, `develop`, `release`, `production`, or `staging`.

---

#### `tools/pr_manager.py` — GitHub PR Creator

**What it does:** Opens a GitHub Pull Request via the **PyGitHub** library.

**Key function:** `create_pull_request(github_repo, fix_branch, base_branch, plan, validation, pr_description, draft)`

- Reads `GITHUB_TOKEN` from the environment.
- If an LLM-generated `pr_description` is available, uses it; otherwise falls back to a structured deterministic Markdown template.
- Creates a draft PR by default (safer — human must review before merging).
- Returns `(pr_url, pr_number)`.

---

### 4.6 `prompts/templates.py` — LLM Prompts

**What it does:** Stores all prompt strings as plain Python constants. Keeping prompts here means they can be version-controlled and swapped independently of agent logic.

| Prompt | Used by | Purpose |
|---|---|---|
| `ANALYZE_VULNERABILITY_SYSTEM` | `analyzer.py` | System role: senior security/Node.js engineer |
| `ANALYZE_VULNERABILITY_USER` | `analyzer.py` | Per-vuln analysis request with full context |
| `PLAN_REMEDIATION_SYSTEM` | `planner.py` | System role: senior DevSecOps engineer |
| `PLAN_REMEDIATION_USER` | `planner.py` | Asks LLM to review and refine the plan |
| `GENERATE_COMMIT_MESSAGE_USER` | `workflow.py` | Conventional-commits style message |
| `GENERATE_PR_DESCRIPTION_USER` | `workflow.py` | Full structured PR description |

---

## 5. The End-to-End Workflow (Step by Step)

```
Step 0  Developer runs: vuln-agent run --repo-path /my/app --vuln-file snyk.json ...

Step 1  cli.py: validate CLI args, load config, build AgentState, compile the graph

── ANALYSIS PHASE (no changes to repo) ──────────────────────────────────────────

Step 2  validate_inputs:      check all paths exist and github_repo format is correct
Step 3  inspect_repository:   read package.json, detect monorepo, check git state
Step 4  parse_vulnerabilities: parse the Snyk JSON/CSV into Vulnerability objects
Step 5  analyze_vulnerabilities: LLM decides the fix for each CRITICAL/HIGH vuln
Step 6  plan_remediation:     group vulns by package, build RemediationPlan

── HUMAN APPROVAL GATE ──────────────────────────────────────────────────────────

Step 7  ⏸ Graph pauses. cli.py displays a Rich table showing:
          Package | Current | Target | Action | Confidence | Breaking? | Severities
        Developer types y/n.
        If "n" → exit, no changes made.
        If "y" → plan.approved = True, graph resumes.

── FIX PHASE (modifies repo) ────────────────────────────────────────────────────

Step 8  setup_git_branch:    git fetch, update base branch, create fix branch
Step 9  apply_fixes:         edit package.json, run npm install for each fix
Step 10 validate_fixes:      npm install, npm test, npm build, npm lint,
                              snyk rescan, npm audit — all optional per config
        If validation fails AND high/critical remain AND no second pass yet:
Step 10b second_pass_overrides: bulk-apply npm overrides for remaining pkgs, retry
        If validation fails again:
Step 10c rollback:            git checkout main, delete fix branch, pop stash → EXIT

── COMMIT + PR PHASE ────────────────────────────────────────────────────────────

Step 11 commit_changes:      LLM writes commit message; git add, git commit
Step 12 final_snyk_check:    authoritative snyk test for the PR report
Step 13 push_and_create_pr:  git push; LLM writes PR description; GitHub API creates PR
Step 14 final_report:        full audit log printed to console

── DONE ─────────────────────────────────────────────────────────────────────────

Output: "✓ Pull Request created successfully! https://github.com/..."
```

---

## 6. LLM vs. Deterministic — What Uses AI?

Only four things in the entire pipeline involve the LLM:

| What | Where | Why AI is needed |
|---|---|---|
| Vulnerability analysis | `analyzer.py` | Semver reasoning, understanding breaking-change risk, determining whether a fix is safe |
| Plan refinement | `planner.py` | Detecting cross-package conflicts or ordering issues |
| Commit message | `workflow.py` `node_commit_changes` | Natural language generation |
| PR description | `workflow.py` `node_push_and_create_pr` | Structured Markdown summary |

Everything else — parsing files, inspecting repos, editing `package.json`, running `npm install`, all Git operations, creating the GitHub PR — is **100% deterministic code**.

The LLM gateway used is **IBM Consulting Advantage (ICA)**, which exposes an OpenAI-compatible API (`POST /chat-models/chat/completions`). The `ChatOpenAI` class from LangChain is pointed at the ICA base URL.

---

## 7. Human Approval Gate

The workflow is designed around a mandatory human checkpoint **before any file is touched**.

- The graph is compiled with `interrupt_before=["human_approval"]`.
- After `plan_remediation` runs, the LangGraph `MemorySaver` checkpointer saves the entire state.
- The `cli.py` detects the interrupt and displays the plan.
- If approved, `cli.py` calls `graph.update_state(...)` to mark `plan.approved = True`, then resumes `graph.stream(None, ...)`.
- If `AUTO_APPROVE=true` (CI mode), the `node_human_approval` node simply sets `plan.approved = True` and continues.

Even with approval, items marked `requires_human_approval=True` (major version bumps, package replacements, low-confidence fixes) are **skipped by the executor**. They appear in the PR description as requiring manual action.

---

## 8. Safety Guardrails

The agent enforces several hard constraints that cannot be overridden by the LLM:

| Guardrail | Where enforced |
|---|---|
| Never commits to `main`/`master`/protected branches | `git_manager.py` `push_branch()` |
| Never force-pushes | `git_manager.py` — uses only `git push`, never `--force` |
| Never upgrades to "latest" | LLM prompt instructions + version validation in `analyzer.py` |
| LLM-hallucinated versions rejected | `packaging.version.Version()` in `analyzer.py`; falls back to Snyk's `fixed_version` |
| Major version bumps always flagged | Deterministic post-processing in `analyzer.py` forces `breaking_change_risk=True` |
| Package replacements always manual | `executor.py` always skips `replace_package` items |
| Rollback on validation failure | `node_rollback` deletes the fix branch and restores stash |
| Only staged files committed | `git_manager.stage_files()` takes explicit file list; never `git add .` |
| Credentials never stored | All tokens read from environment variables only, never from files or args |
| Full audit trail | Every action logged to `AgentState.audit_log` with UTC timestamps |

---

## 9. Technologies, Languages & Frameworks Used

### Programming Language

| Language | Version | Role |
|---|---|---|
| **Python** | ≥ 3.11 | Entire application |

### AI / Agent Frameworks

| Library | Version | Role |
|---|---|---|
| **LangGraph** | ≥ 0.2.0 | Stateful agent graph — defines nodes, edges, conditional routing, checkpointing, and the human-in-the-loop interrupt mechanism |
| **LangChain** | ≥ 0.3.0 | LLM abstraction layer — `SystemMessage`, `HumanMessage`, `ChatOpenAI` |
| **langchain-openai** | ≥ 0.2.0 | OpenAI-compatible client used to call the IBM Consulting Advantage (ICA) LLM gateway |
| **langchain-anthropic** | ≥ 0.2.0 | Included as a dependency (available as an alternative LLM provider) |

### LLM / AI Service

| Service | Role |
|---|---|
| **IBM Consulting Advantage (ICA) Gateway** | OpenAI-compatible API endpoint hosting the LLM model (e.g. `gpt-5.4`) |

### Data Validation & Serialization

| Library | Version | Role |
|---|---|---|
| **Pydantic** | ≥ 2.0.0 | Data models (`Vulnerability`, `RemediationPlan`, `AgentState`, etc.) with automatic validation, serialization, and enum normalization |

### CLI & Terminal UI

| Library | Version | Role |
|---|---|---|
| **Typer** | ≥ 0.12.0 | CLI framework — defines `vuln-agent run`, `parse`, `inspect` commands |
| **Rich** | ≥ 13.0.0 | Terminal formatting — colored tables, panels, progress, rule separators |

### GitHub Integration

| Library | Version | Role |
|---|---|---|
| **PyGitHub** | ≥ 2.3.0 | GitHub REST API client — creates pull requests via `repo.create_pull()` |

### Version Parsing

| Library | Version | Role |
|---|---|---|
| **packaging** | ≥ 24.0 | Parses and compares semver strings (`packaging.version.Version`) — used to detect major bumps, validate LLM-suggested versions, and compare installed vs. fixed versions |
| **semver** | ≥ 3.0.0 | Additional semver utilities |

### Environment & Configuration

| Library | Version | Role |
|---|---|---|
| **python-dotenv** | ≥ 1.0.0 | Loads `.env` files into environment variables |

### HTTP

| Library | Version | Role |
|---|---|---|
| **httpx** | ≥ 0.27.0 | HTTP client (used internally by LangChain) |

### External Tools (called via subprocess)

| Tool | Role |
|---|---|
| **git** | All version control operations |
| **npm** | `npm install`, `npm test`, `npm run build`, `npm run lint`, `npm audit` |
| **snyk** (optional) | `snyk test --json` for security rescans |

### Security Scanning Input Formats

| Tool | Output format consumed |
|---|---|
| **Snyk CLI** (`snyk test --json`) | Snyk JSON (multiple schema versions supported) |
| **Snyk Web UI** | CSV export |
| **npm** (`npm audit --json`) | npm audit JSON |

### Testing

| Library | Version | Role |
|---|---|---|
| **pytest** | ≥ 8.0.0 | Test runner |
| **pytest-asyncio** | ≥ 0.23.0 | Async test support |

### Key Design Patterns & Techniques

| Pattern / Technique | Where used | Description |
|---|---|---|
| **Agentic workflow (StateGraph)** | `agents/workflow.py` | LangGraph directed graph with conditional edges — each phase is a node that reads and updates shared state |
| **Human-in-the-loop** | `cli.py` + `workflow.py` | Graph pauses before applying fixes; `MemorySaver` checkpointer persists state so it can be resumed after human approval |
| **Hybrid LLM + deterministic** | `analyzer.py`, `planner.py` | LLM handles semantic reasoning; deterministic code validates outputs and enforces safety rules |
| **Structured output prompting** | `prompts/templates.py` | LLM is always instructed to return strict JSON; response is parsed with `json.loads()`; failures fall back to `MANUAL_REVIEW` |
| **LLM retry with exponential backoff** | `analyzer.py` | Up to 3 attempts; delay doubles on each retry |
| **Rollback pattern** | `executor.py`, `git_manager.py` | Deep copy before mutations; git branch deleted on failure |
| **Audit log** | `models/state.py` | Append-only list of `AuditEntry` objects with UTC timestamps — every action is recorded |
| **Singleton config** | `config/settings.py` | `get_config()` returns a cached `AgentConfig` instance |
| **Protected branch enforcement** | `git_manager.py` | Compile-time frozenset of branch names the agent must never push to |
| **Pydantic field validators** | `models/vulnerability.py` | `@field_validator` normalizes severity strings (e.g. `"moderate"` → `Severity.MEDIUM`) and strips semver prefixes |
| **Strategy pattern** | `executor.py` | `execute_remediation_plan` dispatches to `_apply_direct_upgrade`, `_apply_npm_override`, etc. based on action type |
| **Environment-only credentials** | `pr_manager.py`, `config/settings.py` | Tokens are never read from files or CLI args; only from `os.environ` |

---

## 10. Environment Variables Reference

All configuration is set via environment variables (or a `.env` file in the project root):

| Variable | Required | Default | Description |
|---|---|---|---|
| `LLM_API_KEY` | ✅ | — | ICA developer API key (bearer token) |
| `LLM_BASE_URL` | ✅ | — | ICA gateway base URL, e.g. `https://api.servicesessentials.ibm.com/v1` |
| `LLM_MODEL` | ✅ | — | LLM model ID, e.g. `gpt-5.4` |
| `LLM_MAX_TOKENS` | optional | `4096` | Max tokens in LLM response |
| `GITHUB_TOKEN` | ✅ for PR | — | GitHub fine-grained PAT with `repo` scope |
| `GITHUB_REPO` | ✅ for PR | — | Target repo in `owner/repo` format |
| `BASE_BRANCH` | optional | `main` | Branch to fork from and PR into |
| `REMOTE_NAME` | optional | `origin` | Git remote name |
| `AUTO_APPROVE` | optional | `false` | `true` skips the human approval prompt (CI only) |
| `CREATE_DRAFT_PR` | optional | `true` | Create PRs as draft (recommended) |
| `RUN_TESTS` | optional | `true` | Run `npm test` after applying fixes |
| `RUN_BUILD` | optional | `true` | Run `npm run build` after applying fixes |
| `RUN_LINT` | optional | `true` | Run `npm run lint` after applying fixes |
| `RUN_SNYK_RESCAN` | optional | `true` | Run `snyk test` after applying fixes |
| `RUN_NPM_AUDIT` | optional | `true` | Run `npm audit` after applying fixes |
| `ALLOW_DIRTY_TREE` | optional | `true` | Allow proceeding with uncommitted changes (they are stashed) |

---

*This document was generated from the source code of the `vuln-agent` project.*
