"""
Configuration loader.

All runtime configuration is read from:
  1. Environment variables (highest priority)
  2. A .env file in the current directory (gitignored)
  3. Defaults defined here

NEVER hardcode credentials. NEVER commit .env files.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# Load .env file if present (does NOT override existing env vars)
load_dotenv()


@dataclass
class AgentConfig:
    # ── LLM provider ─────────────────────────────────────────────────────────
    # Set exactly ONE of these environment variables:
    #   OPENAI_API_KEY   → uses GPT-4o by default
    #   ANTHROPIC_API_KEY → uses Claude 3.5 Sonnet by default
    llm_provider: str = field(
        default_factory=lambda: os.environ.get("LLM_PROVIDER", "openai")
    )
    llm_model: str = field(
        default_factory=lambda: os.environ.get(
            "LLM_MODEL",
            "gpt-4o"   # change to "claude-3-5-sonnet-20241022" for Anthropic
        )
    )
    llm_temperature: float = 0.0   # Always 0 for analysis/planning tasks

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
    # Set ALLOW_DIRTY_TREE=true to run even with uncommitted changes (will stash them)
    allow_dirty_tree: bool = field(
        default_factory=lambda: os.environ.get("ALLOW_DIRTY_TREE", "true").lower() == "true"
    )

    def get_llm(self):
        """Instantiate the configured LLM. Reads API key from environment."""
        if self.llm_provider == "openai":
            from langchain_openai import ChatOpenAI
            api_key = os.environ.get("OPENAI_API_KEY")
            base_url = os.environ.get("OPENAI_API_BASE")
            if not api_key:
                raise ValueError(
                    "OPENAI_API_KEY environment variable is not set. "
                    "Set it in your .env file or shell environment."
                )
            return ChatOpenAI(
                model=self.llm_model,
                temperature=self.llm_temperature,
                api_key=api_key,
                base_url=base_url,
            )
        elif self.llm_provider == "anthropic":
            from langchain_anthropic import ChatAnthropic
            api_key = os.environ.get("ANTHROPIC_API_KEY")
            if not api_key:
                raise ValueError(
                    "ANTHROPIC_API_KEY environment variable is not set."
                )
            return ChatAnthropic(
                model=self.llm_model,
                temperature=self.llm_temperature,
                api_key=api_key,
            )
        else:
            raise ValueError(
                f"Unknown LLM_PROVIDER: '{self.llm_provider}'. "
                "Supported values: 'openai', 'anthropic'"
            )


# Singleton config instance
_config: AgentConfig | None = None


def get_config() -> AgentConfig:
    global _config
    if _config is None:
        _config = AgentConfig()
    return _config
