# vuln-agent

A local agentic application that automatically analyzes and remediates npm dependency vulnerabilities and creates a GitHub Pull Request containing the fixes.

---

## Architecture

```
Snyk CSV/JSON
     ↓
validate_inputs          (deterministic)
     ↓
inspect_repository       (deterministic)
     ↓
parse_vulnerabilities    (deterministic)
     ↓
analyze_vulnerabilities  (LLM — ICA gateway)
     ↓
plan_remediation         (LLM + deterministic)
     ↓
[HUMAN APPROVAL GATE]    ← graph pauses here
     ↓
setup_git_branch         (deterministic)
     ↓
apply_fixes              (deterministic)
     ↓
validate_fixes           (deterministic)
     ↓
commit_changes           (LLM generates message)
     ↓
push_and_create_pr       (LLM generates description)
     ↓
final_report
```

### What uses the LLM vs. what is deterministic

| Component | LLM? | Reason |
|---|---|---|
| Vulnerability parser | No | Structured data, schema-driven |
| Repository inspector | No | File system operations |
| Git operations | No | All git commands are deterministic |
| npm operations | No | Package.json edits and npm install |
| Test/build runner | No | Binary pass/fail |
| **Vulnerability analyzer** | **Yes** | Semver reasoning, breaking-change risk assessment |
| **Remediation planner** | **Yes** | Multi-vulnerability grouping, conflict detection |
| **Commit message** | **Yes** | Natural language |
| **PR description** | **Yes** | Structured summary |
| Human approval gate | Human | Cannot be automated |

---

## Quick Start

### 1. Install

**On macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

**On Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
```

### 2. Configure

**On macOS / Linux:**
```bash
cp .env.example .env
# Edit .env with your API keys
```

**On Windows:**
```powershell
Copy-Item .env.example .env
# Edit .env with your API keys
```

Required environment variables:

| Variable | Required | Description |
|---|---|---|
| `LLM_BASE_URL` | ✅ | ICA gateway base URL |
| `LLM_MODEL` | ✅ | Model ID to use, e.g. `gpt-5.4` |
| `LLM_API_KEY` | ✅ | ICA developer API key (bearer token) |
| `LLM_MAX_TOKENS` | optional | Max response tokens. Default: `4096` |
| `GITHUB_TOKEN` | ✅ for PR creation | Fine-grained PAT with `repo` scope |
| `GITHUB_REPO` | ✅ for PR creation | `owner/repo` format |
| `BASE_BRANCH` | optional | Default: `main` |
| `AUTO_APPROVE` | optional | `true` for CI; default `false` |
| `CREATE_DRAFT_PR` | optional | Default: `true` (recommended) |

### 3. Export vulnerabilities from Snyk

```bash
# Using Snyk CLI:
snyk test --json > /path/to/your/project/vulnerabilities/vulnerabilities.json

# Or export from Snyk web UI as CSV
```

### 4. Run

**On macOS / Linux:**
```bash
vuln-agent run \
  --repo-path /path/to/your/project \
  --vuln-file /path/to/your/project/vulnerabilities/vulnerabilities.json \
  --github-repo your-org/your-repo \
  --base-branch main
```

**On Windows (PowerShell):**
```powershell
vuln-agent run `
  --repo-path C:\path\to\your\project `
  --vuln-file C:\path\to\your\project\vulnerabilities\vulnerabilities.json `
  --github-repo your-org/your-repo `
  --base-branch main
```

The agent will:
1. Parse and display the vulnerabilities
2. Analyze each one using the LLM
3. Show you the remediation plan and **ask for approval**
4. Apply only the approved fixes
5. Run tests, build, lint, and Snyk re-scan
6. Commit, push, and create a draft PR

### 5. Utility commands

**macOS / Linux:**
```bash
# Just parse a vulnerability file (no repo changes)
vuln-agent parse vulnerabilities.json

# Just inspect a repository
vuln-agent inspect /path/to/your/project

# Dry run (analyze + plan only, no modifications)
vuln-agent run --repo-path /path/to/project --vuln-file vulnerabilities.json --dry-run
```

**Windows (PowerShell):**
```powershell
# Just parse a vulnerability file (no repo changes)
vuln-agent parse vulnerabilities.json

# Just inspect a repository
vuln-agent inspect C:\path\to\your\project

# Dry run (analyze + plan only, no modifications)
vuln-agent run --repo-path C:\path\to\project --vuln-file vulnerabilities.json --dry-run
```

---

## Project Structure

```
vuln_agent/
├── agents/
│   └── workflow.py          # LangGraph graph — all nodes and routing
├── tools/
│   ├── parser.py            # Snyk JSON/CSV/npm-audit parser
│   ├── repo_inspector.py    # Repository structure detection
│   ├── analyzer.py          # LLM vulnerability analysis
│   ├── planner.py           # Remediation plan builder
│   ├── executor.py          # package.json editor + npm runner
│   ├── validator.py         # Test/build/Snyk/audit runner
│   ├── git_manager.py       # All Git operations
│   └── pr_manager.py        # GitHub PR creation
├── models/
│   ├── vulnerability.py     # Core Pydantic data models
│   └── state.py             # LangGraph AgentState
├── prompts/
│   └── templates.py         # All LLM prompt strings
├── config/
│   └── settings.py          # Configuration loader
└── cli.py                   # CLI entry point (typer)

tests/
├── fixtures/
│   ├── vulnerabilities.json # Sample Snyk JSON
│   └── vulnerabilities.csv  # Sample Snyk CSV
├── test_parser.py
├── test_repo_inspector.py
├── test_git_manager.py
└── test_executor.py
```

---

## Supported Vulnerability File Formats

| Format | How to generate |
|---|---|
| Snyk JSON | `snyk test --json > vulns.json` |
| Snyk CSV | Export from Snyk web UI |
| npm audit JSON | `npm audit --json > audit.json` |

The parser auto-detects the format from the file extension. It handles multiple Snyk JSON schema versions (the schema changed across Snyk CLI versions) and logs warnings for unrecognised fields rather than hard-failing.

---

## Remediation Actions

| Action | When used | Automated? |
|---|---|---|
| `upgrade_direct` | Package is a direct dependency | ✅ Yes |
| `npm_override` | Transitive dep with a specific safe version | ✅ Yes |
| `upgrade_transitive` | Parent upgrade can resolve it | ✅ Yes (via override) |
| `replace_package` | Unmaintained package, alternative exists | ❌ Manual only |
| `manual_review` | Agent cannot safely determine a fix | ❌ Manual only |
| `no_fix_available` | No upstream fix exists | ❌ Manual only |
| `already_fixed` | Installed version is already safe | ✅ No-op |

---

## Safety Guardrails

The agent enforces these constraints unconditionally:

- **Never commits to main/master** — protected branch list enforced in `git_manager.py`
- **Never force-pushes** — `push_branch()` uses only `git push`, never `--force`
- **Never blindly upgrades to latest** — the LLM is instructed to find the minimum safe version; version strings are validated against semver
- **Major version bumps always flagged** — deterministic post-processing in `analyzer.py` forces `requires_human_approval=True` for any major bump
- **Package replacements always manual** — cannot be automated safely
- **LLM version strings validated** — `packaging.version.Version()` validation rejects hallucinated version strings; falls back to Snyk's `fixed_version`
- **Rollback on validation failure** — if tests/build/audit fails, the fix branch is deleted and stashed changes restored
- **Only staged files committed** — `stage_files()` takes an explicit list; never uses `git add .`
- **Credentials never stored** — all tokens read from environment variables only
- **Audit log** — every action recorded in `AgentState.audit_log` with timestamps

---

## Human Approval

By default the graph **pauses before applying any changes** and shows you:
- Every package to be upgraded with before/after versions
- The action type (direct upgrade, override, etc.)
- Confidence level
- Breaking-change risk
- Which vulnerabilities each change resolves

Items are flagged for **mandatory human approval** when:
- The upgrade crosses a major version boundary (e.g. `1.x → 2.x`)
- The action is `replace_package`
- The LLM confidence is `low` or `none`

Even after you approve, these flagged items are **skipped by the executor** — they appear in the PR description as requiring manual remediation.

---

## Running Tests

```powershell
python -m pytest tests/ -v
```

All 39 tests pass with no external dependencies (LLM calls and npm are mocked in executor tests).

---

## CI / Automated Mode

For automated pipelines, set `AUTO_APPROVE=true`. The human gate is bypassed.
Only do this if:
- You have reviewed the remediation strategy in advance
- The pipeline has a mandatory PR review before merge
- PRs are created as drafts (`CREATE_DRAFT_PR=true`, the default)

---

## Common Errors

| Error | Solution |
|---|---|
| `ANTHROPIC_AUTH_TOKEN environment variable is not set` | Add token to `.env` file |
| `ANTHROPIC_BASE_URL environment variable is not set` | Add base URL to `.env` file |
| `ANTHROPIC_DEFAULT_OPUS_MODEL environment variable is not set` | Add model name to `.env` file |
| `GITHUB_TOKEN environment variable is not set` | Generate token at github.com/settings/tokens |
| `Repository path does not exist` | Check `--repo-path` argument |
| `Base branch 'main' not found` | Set `--base-branch` to your actual branch name |
| `Working tree is dirty` | Commit/stash your changes, or set `ALLOW_DIRTY_TREE=true` |
| `npm install failed` | The executor rolls back package.json — check the error output |
| LLM returns invalid JSON | The analyzer falls back to `manual_review` — check LLM API key |
