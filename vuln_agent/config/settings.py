"""
Configuration loader.

All runtime configuration is read from:
  1. Environment variables (highest priority)
  2. A .env file in the current directory (gitignored)
  3. Defaults defined here

NEVER hardcode credentials. NEVER commit .env files.

Required environment variables for LLM (IBM Consulting Advantage gateway):
  LLM_BASE_URL   — ICA gateway base URL
                   (e.g. https://api.servicesessentials.ibm.com/v1)
  LLM_MODEL      — model id from GET /chat-models/models
                   (e.g. gpt-5.4)
  LLM_API_KEY    — ICA developer API key (bearer token)
  LLM_MAX_TOKENS — maximum tokens in the response (default: 4096)

The ICA gateway is OpenAI-compatible; requests go to
  POST {LLM_BASE_URL}/chat-models/chat/completions
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from dotenv import load_dotenv

# Load .env file if present (does NOT override existing env vars)
load_dotenv()


@dataclass
class AgentConfig:
    # ── LLM ──────────────────────────────────────────────────────────────────
    llm_max_tokens: int = field(
        default_factory=lambda: int(os.environ.get("LLM_MAX_TOKENS", "4096"))
    )

    # ── GitHub ────────────────────────────────────────────────────────────────
    # GITHUB_TOKEN is read directly in pr_manager.py — never stored in config
    github_repo: str = field(
        default_factory=lambda: os.environ.get("GITHUB_REPO", "")
    )

    # ── Agent behaviour ───────────────────────────────────────────────────────
    base_branch: str = field(
        default_factory=lambda: os.environ.get("BASE_BRANCH", "main")
    )
    remote_name: str = field(
        default_factory=lambda: os.environ.get("REMOTE_NAME", "origin")
    )
    auto_approve: bool = field(
        default_factory=lambda: os.environ.get("AUTO_APPROVE", "false").lower() == "true"
    )

    # Require human approval for items with breaking_change_risk
    require_approval_for_breaking: bool = True

    # Create PRs as draft by default (safer: requires human review before merge)
    create_draft_pr: bool = field(
        default_factory=lambda: os.environ.get("CREATE_DRAFT_PR", "true").lower() == "true"
    )

    # ── Validation controls ───────────────────────────────────────────────────
    run_tests: bool = field(
        default_factory=lambda: os.environ.get("RUN_TESTS", "true").lower() == "true"
    )
    run_build: bool = field(
        default_factory=lambda: os.environ.get("RUN_BUILD", "true").lower() == "true"
    )
    run_lint: bool = field(
        default_factory=lambda: os.environ.get("RUN_LINT", "true").lower() == "true"
    )
    run_snyk_rescan: bool = field(
        default_factory=lambda: os.environ.get("RUN_SNYK_RESCAN", "true").lower() == "true"
    )
    run_npm_audit: bool = field(
        default_factory=lambda: os.environ.get("RUN_NPM_AUDIT", "true").lower() == "true"
    )

    # ── Safety overrides ──────────────────────────────────────────────────────
    allow_dirty_tree: bool = field(
        default_factory=lambda: os.environ.get("ALLOW_DIRTY_TREE", "true").lower() == "true"
    )

    def get_llm(self):
        """Instantiate the LLM client for the IBM Consulting Advantage gateway.

        The ICA gateway exposes an OpenAI-compatible API, so we use ChatOpenAI
        pointed at: {LLM_BASE_URL}/chat-models

        Required env vars:
          LLM_API_KEY    — ICA developer API key (bearer token)
          LLM_BASE_URL   — ICA base URL, e.g. https://api.servicesessentials.ibm.com/v1
          LLM_MODEL      — model id, e.g. gpt-5.4
          LLM_MAX_TOKENS — max response tokens (default: 4096)
        """
        from langchain_openai import ChatOpenAI

        api_key = os.environ.get("LLM_API_KEY", "").strip()
        if not api_key:
            raise ValueError(
                "LLM_API_KEY is not set. Add it to your .env file."
            )

        base_url = os.environ.get("LLM_BASE_URL", "").strip()
        if not base_url:
            raise ValueError(
                "LLM_BASE_URL is not set. Add it to your .env file."
            )

        model = os.environ.get("LLM_MODEL", "").strip()
        if not model:
            raise ValueError(
                "LLM_MODEL is not set. Add it to your .env file. "
                "Example: LLM_MODEL=gpt-5.4"
            )

        # ICA's chat-models namespace is the OpenAI-compatible endpoint.
        # ChatOpenAI appends /chat/completions automatically.
        ica_base = base_url.rstrip("/") + "/chat-models"

        return ChatOpenAI(
            model=model,
            max_tokens=self.llm_max_tokens,  # type: ignore[call-arg]
            base_url=ica_base,
            api_key=api_key,  # type: ignore[arg-type]
        )


# Singleton config instance
_config: AgentConfig | None = None


def get_config() -> AgentConfig:
    global _config
    if _config is None:
        _config = AgentConfig()
    return _config
